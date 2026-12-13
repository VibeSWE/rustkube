#!/usr/bin/env python3
"""Offline unit tests for the `three-node-ha` release gate harness
(`test_three_node_ha.py`): argv construction, Lease timing validation,
bootstrap kubeconfig rendering, rolling order, availability / split-brain /
integrity verdicts (every phase), raft-sample coverage, upgrade-mode join and
hand-off rules, the `Cluster.kubectl` runner and the op-log windows.

Run (also under `python3 -O`; the harness never relies on `assert`):
    python3 -m unittest -v tools/three-node-ha/test_unit.py
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock
import contextlib
import io
from pathlib import Path

HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location("three_node_ha_gate", HERE / "test_three_node_ha.py")
if _spec is None or _spec.loader is None:  # pragma: no cover
    raise ImportError("cannot load test_three_node_ha.py")
g = importlib.util.module_from_spec(_spec)
sys.modules["three_node_ha_gate"] = g
_spec.loader.exec_module(g)

_ci_spec = importlib.util.spec_from_file_location("ha_rc_ci", HERE / "rc_ci.py")
if _ci_spec is None or _ci_spec.loader is None:  # pragma: no cover
    raise ImportError("cannot load rc_ci.py")
ci = importlib.util.module_from_spec(_ci_spec)
_ci_spec.loader.exec_module(ci)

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

    def test_integrity_violations_fail_every_phase(self) -> None:
        stale = {"t": 1.0, "kind": f"api-{g.STALE_READ}", "detail": "x 404"}
        avail = {"t": 1.0, "kind": "api-write", "detail": "503"}
        api = {"ok": 40, "failed": 2, "failures": [avail, stale], "max_gap_s": 0.5}
        # Tolerated availability failures (SIGKILL) never hide a stale read.
        probs = g.assess_window("sigkill", api, None, require_zero_failures=False)
        self.assertEqual(len(probs), 1)
        self.assertIn("integrity", probs[0])
        kstale = {"t": 1.0, "kind": f"kubectl-{g.STALE_READ}", "detail": "NotFound"}
        kube = {"ok": 3, "failed": 1, "failures": [kstale], "max_gap_s": 0.5}
        good = {"ok": 40, "failed": 0, "failures": [], "max_gap_s": 0.5}
        probs = g.assess_window("sigkill", good, kube, require_zero_failures=False)
        self.assertEqual(len(probs), 1)
        self.assertIn("kubectl integrity", probs[0])
        self.assertEqual(g.integrity_violations(None), [])
        self.assertEqual(g.integrity_violations(api), [stale])

    def test_oplog_window_keeps_every_integrity_violation(self) -> None:
        log = g.OpLog()
        for i in range(30):
            log.fail(float(i), "api-write", "503")
        log.fail(31.0, f"api-{g.STALE_READ}", "missing")
        w = log.window(0.0, 40.0)
        self.assertEqual(w["failed"], 31)
        self.assertLessEqual(len(w["failures"]), 20)
        self.assertEqual(len(g.integrity_violations(w)), 1)

    def test_roll_requires_kubectl_successes(self) -> None:
        good = {"ok": 40, "failed": 0, "failures": [], "max_gap_s": 0.5}
        idle = {"ok": 0, "failed": 0, "failures": [], "max_gap_s": 9.0}
        probs = g.assess_window("rolling", good, idle, require_zero_failures=True, require_kubectl_ok=True)
        self.assertEqual(len(probs), 1)
        self.assertIn("kubectl", probs[0])
        self.assertEqual(len(g.assess_window("rolling", good, None, True, require_kubectl_ok=True)), 1)
        self.assertEqual(g.assess_window("rolling", good, dict(good), True, require_kubectl_ok=True), [])

    def test_raft_samples_must_cover_every_phase(self) -> None:
        self.assertEqual(len(g.raft_sample_problems([], {"rolling": (0.0, 1.0)})), 1)
        samples = [(0.5, 1, 2, "leader"), (2.5, 2, 3, "leader")]
        self.assertEqual(g.raft_sample_problems(samples, {"rolling": (0.0, 1.0), "sigkill": (2.0, 3.0)}), [])
        probs = g.raft_sample_problems(samples, {"rolling": (0.0, 1.0), "sigkill": (4.0, 5.0)})
        self.assertEqual(len(probs), 1)
        self.assertIn("sigkill", probs[0])


class ConflictReadback(unittest.TestCase):
    def test_conflict_then_missing_or_foreign_value_is_an_integrity_violation(self) -> None:
        self.assertEqual(g.conflict_readback(200, "v", "v"), "ok")
        self.assertEqual(g.conflict_readback(200, "other", "v"), g.STALE_READ)
        self.assertEqual(g.conflict_readback(200, None, "v"), g.STALE_READ)
        self.assertEqual(g.conflict_readback(404, None, "v"), g.STALE_READ)
        for status in (0, 500, 503, 504, 429):
            self.assertEqual(g.conflict_readback(status, None, "v"), "unknown")

    def test_kubectl_get_status(self) -> None:
        cp = subprocess.CompletedProcess
        self.assertEqual(g.kubectl_get_status(cp([], 0, "{}", "")), 200)
        nf = 'Error from server (NotFound): configmaps "x" not found'
        self.assertEqual(g.kubectl_get_status(cp([], 1, "", nf)), 404)
        self.assertEqual(g.kubectl_get_status(cp([], 1, "", "connection refused")), 0)
        self.assertEqual(g.kubectl_get_status(cp([], 124, "", "timeout")), 0)

    def test_both_probers_record_a_stale_read_after_a_conflict(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            c = g.Cluster(root, root / "server", root / "kubectl", None)
            c.set_up(1, True)
            # API prober: create -> 409, read-back -> 404.
            calls: list[str] = []

            def api(vid: int, method: str, path: str, body: bytes | None = None) -> tuple[int, bytes]:
                calls.append(method)
                return (409, b"") if method == "POST" else (404, b"")

            c._api = api  # type: ignore[method-assign]
            self.assertFalse(c._api_write(1, "probe-api-000001", "v"))
            self.assertEqual(calls, ["POST", "GET"])
            bad = g.integrity_violations(c.api_log.window(0.0, time.monotonic() + 1))
            self.assertEqual(len(bad), 1)
            # kubectl prober: AlreadyExists -> get returns another value.
            other = json.dumps(g.probe_cm_manifest("probe-kubectl-00001", "foreign"))

            def kubectl(vid: int, args: list[str], stdin_text: str | None = None, timeout: float = 15.0) -> subprocess.CompletedProcess[str]:
                if args[0] == "create":
                    return subprocess.CompletedProcess(args, 1, "", "Error from server (AlreadyExists): exists")
                return subprocess.CompletedProcess(args, 0, other, "")

            c.kubectl = kubectl  # type: ignore[method-assign]
            ok = c._kubectl_op(1, "write", "probe-kubectl-00001", "mine", ["create", "-f", "-"], "{}")
            self.assertFalse(ok)
            bad = g.integrity_violations(c.kubectl_log.window(0.0, time.monotonic() + 1))
            self.assertEqual(len(bad), 1)
            self.assertIn("AlreadyExists", bad[0]["detail"])


class ProbeAccounting(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        self.c = g.Cluster(root, root / "server", root / "kubectl", None)
        self.c.set_up(1, True)

    def test_stop_after_write_does_not_report_an_unsent_read(self) -> None:
        def write(*args):
            self.c.stop.set()
            return 201, b""

        with mock.patch.object(self.c, "_api", side_effect=write) as request:
            self.c.api_prober()
        self.assertEqual(request.call_count, 1)
        self.assertEqual(len(self.c.api_log.successes), 1)
        self.assertEqual(self.c.api_log.failures, [])

    def test_stop_before_first_attempt_is_neither_failure_nor_success(self) -> None:
        self.c.stop.set()
        self.assertFalse(self.c._api_write(1, "n", "v"))
        self.assertFalse(self.c._kubectl_op(1, "read", "n", "v", ["get"], None))
        for log in (self.c.api_log, self.c.kubectl_log):
            self.assertEqual((log.successes, log.failures), ([], []))

    def test_shutdown_preserves_attempted_errors_and_real_timeouts(self) -> None:
        def unavailable(*args):
            self.c.stop.set()
            return 503, None

        with mock.patch.object(self.c, "_api_get_value", side_effect=unavailable):
            self.assertFalse(self.c._api_read(1, "n", "v"))
        self.assertIn("503", self.c.api_log.failures[0]["detail"])
        self.c.stop.clear()
        self.c.set_up(1, False)
        with mock.patch.object(g, "OP_BUDGET_S", 0):
            self.assertFalse(self.c._api_write(2, "n", "v"))
        self.assertEqual([f["kind"] for f in self.c.api_log.failures], ["api-read", "api-write"])

    def test_totals_measure_only_the_load_interval(self) -> None:
        with mock.patch.object(g.time, "monotonic", return_value=300.0), mock.patch.object(g.threading, "Thread"):
            self.c.start_load()
        for log in (self.c.api_log, self.c.kubectl_log):
            log.ok(300.1)
            log.ok(300.2)
            log.retried()
            log.fail(300.2999, "api-stale-read", "missing")
        with mock.patch.object(g.time, "monotonic", return_value=300.29995):
            totals = self.c.load_totals()
        for client in ("api", "kubectl"):
            self.assertEqual(totals[client]["max_gap_s"], 0.1)
            self.assertEqual(totals[client]["retries"], 1)
            self.assertEqual(len(g.integrity_violations(totals[client])), 1)

    def test_leader_kills_monitor_raft_and_api_only(self) -> None:
        with mock.patch.object(g.threading, "Thread") as thread:
            self.c.start_load(with_kubectl=False)
        self.assertCountEqual(
            [call.kwargs["target"] for call in thread.call_args_list],
            [self.c.api_prober, self.c.raft_monitor],
        )


class RcQualification(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        self.base, self.target = root / "rc1", root / "rc2"
        for idx, directory in enumerate((self.base, self.target), 1):
            binaries = {}
            (directory / "bin").mkdir(parents=True)
            for name, package, binary in ci.rc.SHIPPED_BINARIES:
                data = f"{name}-{idx}".encode()
                path = directory / "bin" / name
                path.write_bytes(data)
                path.chmod(0o755)
                binaries[name] = dict(package=package, bin=binary, sha256=hashlib.sha256(data).hexdigest(), size_bytes=len(data))
            manifest = dict(
                schema=1, branch=ci.rc.DEFAULT_BRANCH, rc_id=directory.name, commit=str(idx) * 40,
                profile="release", cargo_profile=dict(lto="fat", codegen_units=1),
                builder="colab", results_file="results.jsonl", binaries=binaries,
                multicall_aliases=ci.rc.make_alias_links(directory / "bin"),
            )
            ci.rc.atomic_write_json(directory / "manifest.json", manifest)
        self.inputs = dict(previous_rc_manifest=(self.base / "manifest.json").read_text(),
                           rc_manifest=(self.target / "manifest.json").read_text())
        self.args = ["--bin-dir", str(self.base / "bin"), "--upgrade-bin-dir", str(self.target / "bin"),
                     "--base-rc", str(self.base / "manifest.json"), "--rc", str(self.target / "manifest.json")]

    def test_dispatch_rejects_missing_or_untrusted_manifest_fields(self) -> None:
        with self.assertRaisesRegex(ValueError, "previous_rc_manifest"):
            ci.read_pair({"rc_manifest": self.inputs["rc_manifest"]})
        for change in (dict(results_file="../outside"), dict(profile="gate"), dict(branch="other"),
                       dict(commit="a" * 40 + "\n"), dict(multicall_aliases=[])):
            with self.subTest(change=change), self.assertRaises((ValueError, ci.rc.RcError)):
                m = json.loads(self.inputs["rc_manifest"]) | change
                ci.read_pair(self.inputs | {"rc_manifest": json.dumps(m)})

    def test_dispatch_requires_a_real_upgrade(self) -> None:
        old = json.loads(self.inputs["previous_rc_manifest"])
        for key in ("rc_id", "commit", "binaries"):
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "distinct"):
                m = json.loads(self.inputs["rc_manifest"]) | {key: old[key]}
                ci.read_pair(self.inputs | {"rc_manifest": json.dumps(m)})

    def test_each_build_pins_its_own_compilers(self) -> None:
        versions = {"rc_rustc": "1.100.1", "rc_gcc": "13.3.0-6ubuntu2~24.04.2"}
        different = versions | {"previous_rc_gcc": "13.3.0-6ubuntu2~24.04.1", "previous_rc_rustc": "1.99.0"}
        self.assertEqual(ci.toolchain(versions, "previous"), ci.toolchain(different, "candidate"))
        self.assertEqual(ci.toolchain(different, "previous"), ("1.99.0", "13.3.0-6ubuntu2~24.04.1"))
        for key, value in (("rc_rustc", "stable"), ("rc_gcc", "13.3.0-1\nvalue=x"), ("rc_gcc", "")):
            with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                ci.toolchain(versions | {key: value}, "candidate")

    def test_history_requires_forward_order_on_the_release_branch(self) -> None:
        pair = ci.read_pair(self.inputs)
        for codes in ((1,), (0, 1)):
            with mock.patch.object(ci.subprocess, "run", side_effect=[mock.Mock(returncode=c) for c in codes]), \
                    self.assertRaisesRegex(ValueError, "not an ancestor"):
                ci.check_history(pair, HERE)

    def test_each_job_requires_one_counting_result_for_its_own_gate(self) -> None:
        path = self.target / "manifest.json"
        with self.assertRaisesRegex(ValueError, "expected one result"):
            ci.check_result(path, "three-node-ha")
        for suite, gate in (("three-node-ha", g.GATE), ("leader-kills", g.LEADER_KILLS_GATE),
                            ("rolling-upgrade", g.ROLLING_UPGRADE_GATE)):
            results = self.target / "results.jsonl"
            results.unlink(missing_ok=True)
            entry = ci.rc.record_gate_result(path, gate, "PASS", "report.json", verified_binaries=["rustkube-server-single"])
            ci.check_result(path, suite)
            for change in (dict(commit="b" * 40), dict(manifest_sha256="f" * 64), dict(gate="unrelated"),
                           dict(counts_for_gate=False), dict(verified_binaries=["rk-shadow-mirror"])):
                with self.subTest(suite=suite, change=change), self.assertRaises(ValueError):
                    results.write_text(json.dumps(entry | change))
                    ci.check_result(path, suite)

    def test_rc_upgrade_requires_both_manifests_and_cannot_be_a_kill_loop(self) -> None:
        for args in (self.args[:-2], self.args[:4] + self.args[6:], self.args + ["--leader-kills", "20"]):
            with self.subTest(args=args), contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                g.parse_args(args)

    def test_tampered_binary_on_either_side_stops_before_cluster_start(self) -> None:
        for directory in (self.base, self.target):
            binary = directory / "bin" / "rustkube"
            data = binary.read_bytes()
            binary.write_bytes(b"x" * len(data))
            report = {}
            with self.subTest(directory=directory), mock.patch.object(g.skew_install, "resolve") as resolve, \
                    self.assertRaisesRegex(g.GateError, "digest mismatch"):
                g.run_live_gate(g.parse_args(self.args), report)
            binary.write_bytes(data)
            resolve.assert_not_called()
            self.assertNotIn("rc", report)

    def test_upgrade_binds_the_old_worker_and_both_servers_and_records_only_target(self) -> None:
        with mock.patch.object(g.skew_install, "resolve", side_effect=g.GateError("after verification")), \
                mock.patch.object(g.signal, "signal"), contextlib.redirect_stdout(io.StringIO()) as stdout:
            self.assertEqual(g.main(self.args + ["--rc-log-ref", "https://example.test/runs/42"]), 1)
        report = json.loads(stdout.getvalue())
        self.assertEqual(report["error"], "after verification")
        self.assertEqual(report["base_rc"]["verified_binaries"], ["rustkube", "rustkube-server-single"])
        self.assertEqual(report["rc"]["verified_binaries"], ["rustkube-server-single"])
        self.assertFalse((self.base / "results.jsonl").exists())
        result = json.loads((self.target / "results.jsonl").read_text())
        self.assertEqual((result["gate"], result["rc_id"]), ("three-node-ha-rolling-upgrade", "rc2"))
        self.assertEqual(result["log_ref"], "https://example.test/runs/42")
        self.assertIn(report["base_rc"]["manifest_sha256"], result["notes"])
        self.assertFalse(result["counts_for_gate"])


class UpgradeMode(unittest.TestCase):
    def test_agent_joins_via_follower_or_base_leader(self) -> None:
        self.assertEqual(g.agent_join_target((1, 2, 3), 2, None), 1)
        self.assertEqual(g.agent_join_target((1, 2, 3), 1, None), 2)
        self.assertEqual(g.agent_join_target((1, 2, 3), 2, Path("/new/rustkube-server-single")), 2)

    def test_transfer_expected_only_for_the_binary_under_test(self) -> None:
        base, new = Path("/base/rustkube-server-single"), Path("/new/rustkube-server-single")
        # Plain roll: the base binary is the one under test.
        self.assertTrue(g.transfer_expected(str(base), base, None))
        self.assertFalse(g.transfer_expected("/other", base, None))
        # Upgrade: a leader still on the base binary may predate the hand-off.
        self.assertFalse(g.transfer_expected(str(base), base, new))
        self.assertTrue(g.transfer_expected(str(new), base, new))


class KubectlRunner(unittest.TestCase):
    def test_cluster_kubectl_method_runs_the_kubectl_binary(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fake = root / "kubectl"
            fake.write_text('#!/bin/sh\nfor a in "$@"; do echo "$a"; done\ncat\n')
            fake.chmod(0o755)
            c = g.Cluster(root, root / "server", fake, None)
            self.assertEqual(c.kubectl_bin, fake)
            c.kcs[1] = root / "voter-1.kubeconfig"
            res = c.kubectl(1, ["get", "configmap", "x"], stdin_text="manifest")
            self.assertEqual(res.returncode, 0, res.stderr)
            lines = res.stdout.split("\n")
            self.assertEqual(lines[0], f"--kubeconfig={c.kcs[1]}")
            self.assertTrue(lines[1].startswith("--request-timeout="))
            self.assertEqual(lines[2:5], ["get", "configmap", "x"])
            self.assertIn("manifest", res.stdout)

    def test_cluster_kubectl_timeout_is_rc_124(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            slow = root / "kubectl"
            slow.write_text("#!/bin/sh\nexec sleep 5\n")
            slow.chmod(0o755)
            c = g.Cluster(root, root / "server", slow, None)
            c.kcs[2] = root / "voter-2.kubeconfig"
            res = c.kubectl(2, ["version"], timeout=0.3)
            self.assertEqual(res.returncode, 124)
            self.assertIn("timeout", res.stderr)

    def test_self_test_and_args(self) -> None:
        g.run_self_test()
        a = g.parse_args(["--bin-dir", "/x", "--upgrade-bin-dir", "/y", "--no-download"])
        self.assertEqual((a.bin_dir, a.upgrade_bin_dir, a.no_download, a.self_test), ("/x", "/y", True, False))
        self.assertEqual(g.main(["--self-test"]), 0)


class LeaderKills(unittest.TestCase):
    """`--leader-kills N`: percentile math, the p99 verdict and log forensics."""

    def rounds(self, times: list[float | None]) -> list[dict]:
        return [{"round": i + 1, "failover_s": t} for i, t in enumerate(times)]

    def test_nearest_rank(self) -> None:
        xs = [float(i) for i in range(1, 21)]
        self.assertEqual(g.nearest_rank(xs, 0.5), 10.0)
        self.assertEqual(g.nearest_rank(xs, 0.99), 20.0)  # n <= 100: p99 is the max
        self.assertEqual(g.nearest_rank(list(reversed(xs)), 0.95), 19.0)
        self.assertEqual(g.nearest_rank([3.0], 0.01), 3.0)
        with self.assertRaises(g.GateError):
            g.nearest_rank([], 0.5)
        with self.assertRaises(g.GateError):
            g.nearest_rank(xs, 0.0)

    def test_summary(self) -> None:
        s = g.failover_summary([2.5] * 19 + [4.9])
        self.assertEqual(s, {"n": 20, "p50": 2.5, "p99": 4.9, "max": 4.9})

    def test_all_fast_passes(self) -> None:
        self.assertEqual(g.leader_kill_problems(self.rounds([2.0 + i / 20 for i in range(20)]), 20), [])

    def test_one_slow_kill_fails_p99(self) -> None:
        # The F-053 shape: one split election costs a second timeout (7.3 s).
        p = g.leader_kill_problems(self.rounds([2.5] * 19 + [7.3]), 20)
        self.assertEqual(len(p), 1)
        self.assertIn("p99 failover 7.3s >= budget 5.0s", p[0])

    def test_budget_is_exclusive(self) -> None:
        self.assertTrue(g.leader_kill_problems(self.rounds([1.0] * 19 + [5.0]), 20))

    def test_stuck_round_fails_even_if_rest_fast(self) -> None:
        p = g.leader_kill_problems(self.rounds([1.0] * 19 + [None]), 20)
        self.assertTrue(any("rounds [20]" in x for x in p), p)

    def test_too_few_or_missing_rounds_fail(self) -> None:
        self.assertTrue(g.leader_kill_problems(self.rounds([1.0] * 5), 5))
        self.assertTrue(any("ran 19 of 20" in x for x in g.leader_kill_problems(self.rounds([1.0] * 19), 20)))

    def test_parse_raft_events(self) -> None:
        text = "\n".join([
            "rustkube level=INFO component=raft event=pre_vote_started node_id=3 old_role=follower "
            "new_role=pre_candidate old_term=2 new_term=2 old_leader=1 new_leader=0 "
            "reason=election_timeout elapsed_ms=4100 idle_ms=4100 votes=1/2 last_index=9 commit=9",
            "rustkube level=WARN component=raft event=wal_slow_persist node_id=3 fsync_ms=450",
            "rustkube level=INFO component=api event=request path=/raft/status",
            "rustkube level=INFO component=raft event=leader_elected node_id=3 old_role=candidate "
            "new_role=leader old_term=3 new_term=3 old_leader=0 new_leader=3 reason=quorum_won "
            "elapsed_ms=100 idle_ms=4200 votes=2/2 last_index=10 commit=9",
        ])
        ev = g.parse_raft_events(text)
        self.assertEqual([e["event"] for e in ev], ["pre_vote_started", "wal_slow_persist", "leader_elected"])
        self.assertEqual(ev[1]["fsync_ms"], 450)
        self.assertEqual(ev[0]["idle_ms"], 4100)
        self.assertEqual(ev[0]["votes"], "1/2")
        self.assertEqual(ev[2]["new_term"], 3)
        self.assertEqual(ev[2]["reason"], "quorum_won")

    def test_cli_flag(self) -> None:
        self.assertEqual(g.parse_args(["--leader-kills", "20"]).leader_kills, 20)
        self.assertIsNone(g.parse_args([]).leader_kills)

    def test_below_minimum_fails_closed(self) -> None:
        report: dict = {"checks": {}}
        with self.assertRaises(g.GateError):
            g.run_leader_kills(g.parse_args(["--leader-kills", "3"]), report)

    # --- RC binding in --leader-kills mode (rc2 lk20 ran unbound and recorded nothing while exiting 0) ---

    def _rc_info(self) -> dict:
        return {"rc_id": "rcT", "commit": "c" * 40, "branch": "b", "profile": "release",
                "manifest_sha256": "m" * 64, "verified_binaries": ["rustkube", "rustkube-server-single"]}

    def test_leader_kills_rc_verify_failure_is_gate_error(self) -> None:
        class Hook:
            def verify_rc(self, *a, **k):
                raise RuntimeError("sha mismatch")
        report: dict = {"checks": {}}
        with tempfile.TemporaryDirectory() as d, mock.patch.object(g, "_load_rc_hook", return_value=Hook()):
            with self.assertRaisesRegex(g.GateError, "RC manifest verification failed"):
                g.run_leader_kills(g.parse_args(["--leader-kills", "20", "--bin-dir", d, "--rc", d + "/m.json"]), report)
        self.assertNotIn("rc", report)

    def test_leader_kills_binds_rc_before_running(self) -> None:
        calls: list = []
        info = self._rc_info()
        class Hook:
            def verify_rc(self, rc, bin_dir, names):
                calls.append((rc, str(bin_dir), list(names)))
                return info
        report: dict = {"checks": {}}
        with tempfile.TemporaryDirectory() as d, mock.patch.object(g, "_load_rc_hook", return_value=Hook()):
            # no server binary in d: the run stops at the binary check, AFTER the RC binding
            with self.assertRaises(g.GateError):
                g.run_leader_kills(g.parse_args(["--leader-kills", "20", "--bin-dir", d, "--rc", d + "/m.json"]), report)
        self.assertEqual(calls, [(d + "/m.json", d, ["rustkube-server-single"])])
        self.assertEqual(report["rc"]["manifest_sha256"], "m" * 64)

    def _main_with(self, fake_run, argv: list) -> tuple:
        recorded: list = []
        class Hook:
            def record_rc(self, *a, **k):
                recorded.append((a, k))
        out = io.StringIO()
        with mock.patch.object(g, "run_leader_kills", fake_run), \
                mock.patch.object(g, "_load_rc_hook", return_value=Hook()), \
                mock.patch.object(g.signal, "signal"), contextlib.redirect_stdout(out):
            rc = g.main(argv)
        return rc, json.loads(out.getvalue()), recorded

    def test_main_rc_without_binding_fails_closed(self) -> None:
        def fake_run(args, report):
            report["ok"] = True  # a "passing" run that never bound to the manifest
        rc, rep, recorded = self._main_with(fake_run, ["--leader-kills", "20", "--rc", "/nonexistent/m.json"])
        self.assertEqual(rc, 1)
        self.assertFalse(rep["ok"])
        self.assertIn("did not verify the RC manifest", rep["error"])
        self.assertEqual(recorded, [])

    def test_main_rc_bound_records_leader_kills_gate(self) -> None:
        info = self._rc_info()
        def fake_run(args, report):
            report["rc"] = info
            report["ok"] = True
        rc, rep, recorded = self._main_with(fake_run, ["--leader-kills", "20", "--rc", "/x/m.json"])
        self.assertEqual(rc, 0)
        self.assertEqual(len(recorded), 1)
        a, k = recorded[0]
        self.assertEqual(a[1], g.LEADER_KILLS_GATE)
        self.assertEqual(a[2], "PASS")
        self.assertTrue(k["counts_for_gate"])

    def test_main_without_rc_unchanged(self) -> None:
        def fake_run(args, report):
            report["ok"] = True
        rc, rep, recorded = self._main_with(fake_run, ["--leader-kills", "20"])
        self.assertEqual(rc, 0)
        self.assertTrue(rep["ok"])
        self.assertEqual(recorded, [])


if __name__ == "__main__":
    unittest.main()
