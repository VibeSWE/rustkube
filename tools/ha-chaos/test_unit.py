#!/usr/bin/env python3
"""Offline unit tests for tools/ha-chaos/test_ha_chaos.py (safe under -O / -OO)."""

from __future__ import annotations

import errno
import http.server
import io
import json
import os
import pathlib
import queue
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

TOOLS_DIR = pathlib.Path(__file__).resolve().parent
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

import test_ha_chaos as mod  # noqa: E402


class FakeVoter:
    """A loopback HTTP server mimicking one voter's client API."""

    def __init__(self, node_id: int, cluster: "FakeCluster") -> None:
        self.node_id = node_id
        self.cluster = cluster
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args: object) -> None:  # silence
                pass

            def _send(self, status: int, body: object) -> None:
                raw = json.dumps(body).encode()
                self.send_response(status)
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_PUT(self) -> None:  # noqa: N802
                n = int(self.headers.get("Content-Length", "0"))
                value = self.rfile.read(n).decode()
                status, body = outer.cluster.put(outer.node_id, self.path[len("/kv/"):], value)
                self._send(status, body)

            def do_GET(self) -> None:  # noqa: N802
                if self.path.startswith("/kv/"):
                    status, body = outer.cluster.get(self.path[len("/kv/"):])
                    self._send(status, body)
                else:
                    self._send(200, {"id": outer.node_id, "role": "follower",
                                     "leader": outer.cluster.leader, "term": 1})

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = int(self.server.server_address[1])
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


class FakeCluster:
    def __init__(self, leader: int) -> None:
        self.leader = leader
        self.rev = 0
        self.data: dict[str, tuple[str, int]] = {}
        self.lock = threading.Lock()
        self.voters = {i: FakeVoter(i, self) for i in (1, 2, 3)}
        self.puts_by_node: dict[int, int] = {}

    def put(self, node: int, key: str, value: str) -> tuple[int, object]:
        with self.lock:
            self.puts_by_node[node] = self.puts_by_node.get(node, 0) + 1
            if node != self.leader:
                return 503, {"error": "not the raft leader", "leader": self.leader}
            self.rev += 1
            self.data[key] = (value, self.rev)
            return 200, {"revision": self.rev, "node": node}

    def get(self, key: str) -> tuple[int, object]:
        with self.lock:
            if key not in self.data:
                return 404, {"error": "not found"}
            v, r = self.data[key]
            return 200, {"value": v, "mod_rev": r}

    def ports(self) -> dict[int, int]:
        return {i: v.port for i, v in self.voters.items()}

    def close(self) -> None:
        for v in self.voters.values():
            v.close()


class TestHelpers(unittest.TestCase):
    def test_percentile_nearest_rank(self) -> None:
        self.assertEqual(mod.percentile([], 95), 0.0)
        self.assertEqual(mod.percentile([5.0], 95), 5.0)
        vals = [float(i) for i in range(1, 101)]
        self.assertEqual(mod.percentile(vals, 95), 95.0)
        self.assertEqual(mod.percentile(vals, 50), 50.0)
        self.assertEqual(mod.percentile(vals, 100), 100.0)

    def test_check_raises_even_under_optimize(self) -> None:
        with self.assertRaises(mod.GateError):
            mod.check(False, "boom")
        mod.check(True, "fine")

    def test_converged_requires_identical_views_and_only_allowed_extras(self) -> None:
        exp = {"a": "1", "b": "2"}
        self.assertTrue(mod.converged([dict(exp), dict(exp), dict(exp)], exp, {}))
        self.assertFalse(mod.converged([dict(exp), dict(exp), None], exp, {}))
        self.assertFalse(mod.converged([dict(exp), {"a": "1"}, dict(exp)], exp, {}))
        lost = {"a": "1"}
        self.assertFalse(mod.converged([lost, lost, lost], exp, {}), "lost ack must fail")
        extra = {"a": "1", "b": "2", "c": "3"}
        self.assertFalse(mod.converged([extra] * 3, exp, {}), "unknown key must fail")
        self.assertTrue(mod.converged([extra] * 3, exp, {"c": "3"}))
        self.assertFalse(mod.converged([extra] * 3, exp, {"c": "other"}))
        wrong = {"a": "1", "b": "X"}
        self.assertFalse(mod.converged([wrong] * 3, exp, {}))

    def test_latencies_between_selects_overlapping_writes(self) -> None:
        recs = [mod.WriteRecord("k1", "v", 1, 1, 0.0, 100.0, 1),    # ends 0.1
                mod.WriteRecord("k2", "v", 2, 1, 0.95, 300.0, 1),   # spans into window
                mod.WriteRecord("k3", "v", 3, 1, 1.5, 10.0, 1),     # inside
                mod.WriteRecord("k4", "v", 4, 1, 3.5, 10.0, 1)]     # after
        self.assertEqual(mod.latencies_between(recs, 1.0, 3.0), [300.0, 10.0])

    def test_leader_observer_flags_two_leaders_in_one_term(self) -> None:
        obs = mod.LeaderObserver(None)
        obs.record(1, {"role": "leader", "term": 3})
        obs.record(2, {"role": "leader", "term": 4})
        obs.record(3, {"role": "follower", "term": 4})
        self.assertEqual(obs.dual_leaders(), {})
        obs.record(3, {"role": "leader", "term": 4})
        self.assertEqual(obs.dual_leaders(), {4: [2, 3]})
        self.assertEqual(obs.samples, 4)
        self.assertEqual(obs.leader_samples, 3)
        with self.assertRaises(ValueError):
            obs.record(1, {"role": "leader", "term": "4"})

    def test_parse_args_defaults_and_validation(self) -> None:
        a = mod.parse_args(["--bin-dir", "/x"])
        self.assertEqual(a.scenario_list, list(mod.ALL_SCENARIOS))
        self.assertEqual(a.stall_p95_ms, 250.0)
        self.assertEqual(a.stall_seconds, 2.0)
        self.assertEqual(a.failover_sla_seconds, 5.0)
        self.assertEqual(a.raft_tick_ms, 100)
        self.assertFalse(a.strict_leader_disk_stall)
        a = mod.parse_args(["--bin-dir", "/x", "--scenarios", "partition,leader-kill"])
        self.assertEqual(a.scenario_list, ["partition", "leader-kill"])
        for bad in (["--bin-dir", "/x", "--scenarios", "nope"],
                    ["--bin-dir", "/x", "--stall-seconds", "0"],
                    ["--bin-dir", "/x", "--raft-tick-ms", "0"],
                    ["--bin-dir", "/x", "--stale-writes", "0"]):
            with self.assertRaises(SystemExit):
                mod.parse_args(bad)

    def test_argv_carries_per_voter_isolation_flags(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            c = mod.Cluster(pathlib.Path("/bin/true"), pathlib.Path(d))
            c.links = {(a, b): _FakeLink(9000 + 10 * a + b)
                       for a in mod.VOTER_IDS for b in mod.VOTER_IDS if a != b}
            argv = c.argv(2)
            self.assertIn("--ha-voter", argv)
            self.assertIn("--wal-fdatasync", argv)
            self.assertEqual(argv[argv.index("--node-id") + 1], "2")
            self.assertEqual(argv[argv.index("--data-dir") + 1], str(pathlib.Path(d) / "node-2"))
            spec = argv[argv.index("--initial-cluster") + 1]
            self.assertEqual(spec, f"1=127.0.0.1:9021,2=127.0.0.1:{c.voters[2].raft_port},"
                                   f"3=127.0.0.1:9023")
            dirs = {c.voters[i].data_dir for i in mod.VOTER_IDS}
            self.assertEqual(len(dirs), 3)


class _FakeLink:
    def __init__(self, port: int) -> None:
        self.port = port


class TestProxy(unittest.TestCase):
    def test_link_relays_blocks_and_heals(self) -> None:
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen(8)
        port = srv.getsockname()[1]

        def echo() -> None:
            while True:
                try:
                    c, _ = srv.accept()
                except OSError:
                    return
                threading.Thread(target=_echo_conn, args=(c,), daemon=True).start()

        threading.Thread(target=echo, daemon=True).start()
        link = mod.Link(port)
        try:
            s = socket.create_connection(("127.0.0.1", link.port), timeout=2)
            s.sendall(b"ping")
            self.assertEqual(s.recv(4), b"ping")
            link.set_blocked(True)
            self.assertTrue(link.blocked)
            # The established relay is torn down...
            s.settimeout(2)
            self.assertEqual(_recv_or_eof(s), b"")
            s.close()
            # ...and new connections are dropped while blocked.
            s2 = socket.create_connection(("127.0.0.1", link.port), timeout=2)
            s2.settimeout(2)
            try:
                s2.sendall(b"x")
            except OSError:
                pass
            self.assertEqual(_recv_or_eof(s2), b"")
            s2.close()
            link.set_blocked(False)
            s3 = socket.create_connection(("127.0.0.1", link.port), timeout=2)
            s3.sendall(b"pong")
            self.assertEqual(s3.recv(4), b"pong")
            s3.close()
            self.assertGreaterEqual(link.refused, 1)
        finally:
            link.close()
            srv.close()


def _echo_conn(c: socket.socket) -> None:
    try:
        while True:
            d = c.recv(1024)
            if not d:
                break
            c.sendall(d)
    except OSError:
        pass
    c.close()


def _recv_or_eof(s: socket.socket) -> bytes:
    try:
        return s.recv(16)
    except (ConnectionResetError, BrokenPipeError):
        return b""


class TestWorkload(unittest.TestCase):
    def test_follows_leader_hint_and_records_monotonic_acks(self) -> None:
        fc = FakeCluster(leader=3)
        try:
            wl = mod.Workload(fc.ports(), "chaos/unit", write_deadline=5.0, probe_every=2)
            wl.start()
            deadline = time.monotonic() + 5
            while len(wl.snapshot()) < 10 and time.monotonic() < deadline:
                time.sleep(0.02)
            fc.leader = 1  # failover: the workload must follow the new hint
            n = len(wl.snapshot())
            while len(wl.snapshot()) < n + 10 and time.monotonic() < deadline + 5:
                time.sleep(0.02)
            wl.stop()
            recs = wl.snapshot()
            self.assertGreaterEqual(len(recs), 20)
            self.assertEqual(wl.errors, [])
            self.assertEqual(wl.stale_reads, [])
            self.assertEqual(wl.uncertain, {}, "503s are definite rejections")
            revs = [r.revision for r in recs]
            self.assertEqual(revs, sorted(set(revs)))
            self.assertEqual({r.node for r in recs[:5]}, {3})
            self.assertEqual(recs[-1].node, 1)
            self.assertGreater(wl.probes_ok, 0)
            self.assertEqual(wl.acked_map()[recs[0].key], recs[0].value)
        finally:
            fc.close()

    def test_stale_read_and_uncertain_write_are_detected(self) -> None:
        calls: list[tuple[str, str]] = []

        def fake(port: int, method: str, path: str, body: bytes = b"", timeout: float = 1.0):
            calls.append((method, path))
            if method == "PUT":
                return (504, {"error": "deadline"}) if len(calls) == 1 else (200, {"revision": 7})
            return 200, {"value": "old", "mod_rev": 3}

        wl = mod.Workload({1: 1, 2: 2}, "p", call=fake)
        rec = wl.write_one(0)
        self.assertIsNotNone(rec)
        if rec is not None:
            self.assertEqual(rec.revision, 7)
            self.assertEqual(rec.attempts, 2)
            self.assertEqual(wl.uncertain, {}, "an acked retry of the same key resolves it")
            wl.probe(rec)
        self.assertEqual(len(wl.stale_reads), 1)

        def never(port: int, method: str, path: str, body: bytes = b"", timeout: float = 1.0):
            return None

        wl2 = mod.Workload({1: 1}, "p", call=never, write_deadline=0.1)
        self.assertIsNone(wl2.write_one(5))
        self.assertEqual(wl2.uncertain, {"p/w-000005": "v5"})
        self.assertEqual(len(wl2.errors), 1)

    def test_probe_flags_404_and_malformed_200_as_stale_reads(self) -> None:
        rec = mod.WriteRecord("p/w-000000", "v0", 7, 1, 0.0, 5.0, 1)

        def return_404(port: int, method: str, path: str, body: bytes = b"", timeout: float = 1.0):
            return 404, {"error": "not found"}

        wl_404 = mod.Workload({1: 1, 2: 2}, "p", call=return_404)
        wl_404.probe(rec)
        self.assertEqual(wl_404.probes_ok, 0)
        self.assertEqual(len(wl_404.stale_reads), 1)
        self.assertIn("404", wl_404.stale_reads[0])
        with self.assertRaises(mod.GateError):
            mod.verify_workload("unit-404", wl_404)

        for bad_body in (
            None,
            "not-a-dict",
            {},
            {"value": "v0"},
            {"mod_rev": 7},
            {"value": "v0", "mod_rev": "7"},
            {"value": "v0", "mod_rev": True},
        ):
            def return_bad(port: int, method: str, path: str, body: bytes = b"",
                           timeout: float = 1.0, payload: object = bad_body):
                return 200, payload

            wl_bad = mod.Workload({1: 1, 2: 2}, "p", call=return_bad)
            wl_bad.probe(rec)
            self.assertEqual(wl_bad.probes_ok, 0, f"bad body {bad_body!r} counted as ok")
            self.assertEqual(len(wl_bad.stale_reads), 1, f"bad body {bad_body!r} ignored")
            with self.assertRaises(mod.GateError):
                mod.verify_workload("unit-bad", wl_bad)

    def test_zero_follower_probes_and_404_fail_run_with_workload(self) -> None:
        rec = mod.WriteRecord("p/w-000000", "v0", 7, 1, 0.0, 5.0, 1)

        def return_503(port: int, method: str, path: str, body: bytes = b"", timeout: float = 1.0):
            return 503, {"error": "unavailable"}

        wl_zero = mod.Workload({1: 1, 2: 2}, "p", call=return_503)
        wl_zero.probe(rec)
        self.assertEqual(wl_zero.stale_reads, [])
        self.assertEqual(wl_zero.probes_ok, 0)
        with self.assertRaises(mod.GateError):
            mod.verify_workload("unit-zero", wl_zero)

        # End-to-end through `run_with_workload`: both 404 and all-503 follower reads fail.
        for status, payload in ((404, {"error": "not found"}), (503, {"error": "unavailable"})):
            fc = FakeCluster(leader=1)
            fc.get = lambda _key, st=status, body=payload: (st, body)  # type: ignore[method-assign]
            try:
                with tempfile.TemporaryDirectory() as d:
                    cluster = mod.Cluster(pathlib.Path("/bin/true"), pathlib.Path(d))
                    for i, v in fc.voters.items():
                        cluster.voters[i].client_port = v.port
                    args = mod.parse_args([
                        "--bin-dir", d, "--warmup-seconds", "0.15", "--settle-seconds", "0.05",
                    ])
                    ctx = mod.Ctx(cluster, args)
                    with self.assertRaises(mod.GateError):
                        mod.run_with_workload(ctx, f"unit-{status}", lambda _wl: {})
            finally:
                fc.close()

    def test_leader_sigstop_write_only_finishing_after_sigcont_fails_progress(self) -> None:
        t0, t1 = 10.0, 12.0
        pre = mod.WriteRecord("k0", "v0", 1, 1, 9.0, 50.0, 1)            # finished 9.05 < t0
        spans = mod.WriteRecord("k1", "v1", 2, 2, 9.95, 2500.0, 2)       # finished 12.45 > t1
        started_in = mod.WriteRecord("k2", "v2", 3, 2, 10.5, 2000.0, 2)  # finished 12.50 > t1
        post = mod.WriteRecord("k3", "v3", 4, 2, 12.6, 10.0, 1)          # started > t1

        # Overlapping writes remain included for latency measurement...
        recs = [pre, spans, started_in, post]
        self.assertEqual(mod.latencies_between(recs, t0, t1), [2500.0, 2000.0])
        # ...but none were acknowledged strictly before SIGCONT (`t1`).
        self.assertEqual(mod.acked_during(recs, t0, t1, exclude_node=1), [])

        wl = mod.Workload({1: 1, 2: 2, 3: 3}, "p", acked=list(recs))
        metrics = mod._stall_metrics(wl, t0, t1, 250.0, exclude_node=1)
        self.assertEqual(metrics["writes_in_stall_window"], 2)
        self.assertEqual(metrics["writes_acked_during_stall"], 0)
        with self.assertRaises(mod.GateError):
            mod.verify_stall_progress("leader-stall", metrics)

        # A write attributed to the SIGSTOPped leader itself does not count as majority progress.
        old_leader_rec = mod.WriteRecord("k_old", "v", 5, 1, 10.2, 50.0, 1)
        self.assertEqual(mod.acked_during([pre, old_leader_rec, post], t0, t1, exclude_node=1), [])

        # A write acknowledged by a surviving majority voter strictly before SIGCONT passes.
        in_window = mod.WriteRecord("k_ok", "v", 6, 2, 10.4, 100.0, 1)  # finished 10.5 < t1
        wl_ok = mod.Workload({1: 1, 2: 2, 3: 3}, "p", acked=[pre, spans, in_window, post])
        metrics_ok = mod._stall_metrics(wl_ok, t0, t1, 250.0, exclude_node=1)
        self.assertEqual(metrics_ok["writes_acked_during_stall"], 1)
        mod.verify_stall_progress("leader-stall", metrics_ok)


class TestTeardown(unittest.TestCase):
    def test_teardown_resumes_and_kills_stopped_processes(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            c = mod.Cluster(pathlib.Path("/bin/true"), pathlib.Path(d))
            procs = []
            for i in mod.VOTER_IDS:
                p = subprocess.Popen(["sleep", "60"])
                c.voters[i].proc = p
                procs.append(p)
            c.sigstop(2)
            self.assertTrue(c.voters[2].stopped)
            link = mod.Link(1)
            c.links[(1, 2)] = link
            c.teardown()
            for p in procs:
                self.assertIsNotNone(p.poll())
            self.assertEqual(c.links, {})
            self.assertTrue(all(v.proc is None for v in c.voters.values()))

    def test_run_gate_reports_missing_binary(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            args = mod.parse_args(["--bin-dir", d])
            report = mod.run_gate(args)
            self.assertFalse(report["passed"])
            self.assertFalse(report["counts_for_gate"])
            self.assertIn("is not an executable", report["error"])
            self.assertEqual(report["exit_code"], 1)

    def test_work_dir_removal_failure_fails_gate(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            bin_dir = pathlib.Path(d)
            fake_bin = bin_dir / mod.BIN_NAME
            fake_bin.write_text("#!/bin/sh\nexit 1\n")
            fake_bin.chmod(0o755)
            args = mod.parse_args(["--bin-dir", str(bin_dir), "--scenarios", "process-stall"])
            created: list[pathlib.Path] = []
            real_rmtree = shutil.rmtree

            def fail_rmtree(path: object, *a: object, **kw: object) -> None:
                created.append(pathlib.Path(str(path)))
                raise PermissionError("simulated rmtree failure")

            try:
                with mock.patch.object(mod.shutil, "rmtree", side_effect=fail_rmtree):
                    report = mod.run_gate(args)
                self.assertFalse(report["passed"])
                self.assertFalse(report["work_dir_removed"])
                self.assertIn("failed to remove temporary work dir", str(report.get("error", "")))
            finally:
                for p in created:
                    if p.exists():
                        real_rmtree(p)

    def test_sigterm_reaps_running_and_sigstopped_children_and_removes_work_dir(self) -> None:
        fake_binary_src = f"""#!{sys.executable}
import http.server
import io
import json
import os
import pathlib
import subprocess
import sys
import threading

if len(sys.argv) > 1 and sys.argv[1] == "ha-pki":
    out = pathlib.Path(sys.argv[sys.argv.index("--out") + 1])
    out.mkdir(parents=True, exist_ok=True)
    (out / "ca.der").write_bytes(b"ca")
    sys.exit(0)

node_id = int(sys.argv[sys.argv.index("--node-id") + 1])
addr = sys.argv[sys.argv.index("--client-bind-addr") + 1]
port = int(addr.rsplit(":", 1)[1])
data_dir = pathlib.Path(sys.argv[sys.argv.index("--data-dir") + 1])
pid_dir = pathlib.Path(os.environ["RK_TEST_PID_DIR"])
(pid_dir / f"voter-{{node_id}}.pid").write_text(str(os.getpid()))
(pid_dir / "work_dir.txt").write_text(str(data_dir.parent))
grandchild = subprocess.Popen(["sleep", "60"])
(pid_dir / f"grandchild-{{node_id}}.pid").write_text(str(grandchild.pid))

rev = 0
kv = {{}}
lock = threading.Lock()


class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, st, body):
        raw = json.dumps(body).encode()
        self.send_response(st)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        if self.path == "/healthz":
            self._send(200, {{"ok": True}})
        elif self.path == "/raft/status":
            self._send(200, {{"id": node_id, "role": "leader" if node_id == 1 else "follower",
                             "leader": 1, "term": 1, "revision": rev}})
        elif self.path.startswith("/kv/"):
            k = self.path[len("/kv/"):]
            with lock:
                v, r = kv.get(k, ("v0", 1))
            self._send(200, {{"value": v, "mod_rev": r}})
        else:
            self._send(200, {{"revision": rev, "count": 0, "items": {{}}}})

    def do_PUT(self):
        global rev
        n = int(self.headers.get("Content-Length", "0"))
        val = self.rfile.read(n).decode()
        if node_id != 1:
            self._send(503, {{"error": "not leader", "leader": 1}})
            return
        with lock:
            rev += 1
            kv[self.path[len("/kv/"):]] = (val, rev)
            r = rev
        self._send(200, {{"revision": r, "node": node_id}})


http.server.ThreadingHTTPServer(("127.0.0.1", port), H).serve_forever()
"""
        with tempfile.TemporaryDirectory() as d:
            root = pathlib.Path(d)
            bin_dir = root / "bin"
            pid_dir = root / "pids"
            bin_dir.mkdir()
            pid_dir.mkdir()
            fake_bin = bin_dir / mod.BIN_NAME
            fake_bin.write_text(fake_binary_src)
            fake_bin.chmod(0o755)

            env = os.environ.copy()
            env["RK_TEST_PID_DIR"] = str(pid_dir)
            harness = subprocess.Popen(
                [
                    sys.executable,
                    str(TOOLS_DIR / "test_ha_chaos.py"),
                    "--bin-dir", str(bin_dir),
                    "--scenarios", "process-stall",
                    "--warmup-seconds", "0.2",
                    "--stall-seconds", "15.0",
                    "--settle-seconds", "0.2",
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=env,
            )
            child_pids: list[int] = []
            try:
                # Wait for all 3 fake voters + grandchildren to register and one voter to be SIGSTOPped.
                deadline = time.monotonic() + 15.0
                stopped_seen = False
                while time.monotonic() < deadline:
                    self.assertIsNone(harness.poll(), "harness exited prematurely before SIGTERM")
                    v_files = [pid_dir / f"voter-{i}.pid" for i in mod.VOTER_IDS]
                    g_files = [pid_dir / f"grandchild-{i}.pid" for i in mod.VOTER_IDS]
                    if all(p.exists() for p in v_files + g_files):
                        v_pids = [int(p.read_text().strip()) for p in v_files]
                        g_pids = [int(p.read_text().strip()) for p in g_files]
                        child_pids = v_pids + g_pids
                        for pid in v_pids:
                            proc_status = pathlib.Path(f"/proc/{pid}/status")
                            if proc_status.exists():
                                txt = proc_status.read_text(errors="replace")
                                if "\nState:\tT" in txt or txt.startswith("State:\tT"):
                                    stopped_seen = True
                                    break
                        if stopped_seen:
                            break
                        if not pathlib.Path("/proc").is_dir():
                            os.kill(v_pids[1], signal.SIGSTOP)
                            stopped_seen = True
                            break
                    time.sleep(0.05)
                self.assertTrue(stopped_seen, "expected one voter to be SIGSTOPped before SIGTERM")
                work_dir = pathlib.Path((pid_dir / "work_dir.txt").read_text().strip())
                self.assertTrue(work_dir.exists(), f"expected work dir {work_dir} to exist")

                # Send SIGTERM to the harness while voters are running + one is SIGSTOPped.
                harness.send_signal(signal.SIGTERM)
                harness.wait(timeout=15.0)
                self.assertNotEqual(harness.returncode, 0)

                # Every voter and grandchild in their process groups must be dead & reaped.
                reap_deadline = time.monotonic() + 5.0
                alive = list(child_pids)
                while alive and time.monotonic() < reap_deadline:
                    still = []
                    for pid in alive:
                        try:
                            os.kill(pid, 0)
                            still.append(pid)
                        except ProcessLookupError:
                            pass
                    alive = still
                    if alive:
                        time.sleep(0.05)
                self.assertEqual(alive, [], f"orphaned child/grandchild PIDs survived SIGTERM: {alive}")
                self.assertFalse(work_dir.exists(), f"temp work dir was not removed: {work_dir}")
            finally:
                if harness.poll() is None:
                    harness.kill()
                    harness.wait(timeout=5)
                for stream in (harness.stdout, harness.stderr):
                    if stream is not None:
                        stream.close()
                for pid in child_pids:
                    for sig in (signal.SIGCONT, signal.SIGKILL):
                        try:
                            os.kill(pid, sig)
                        except OSError:
                            pass


# ============================================================ Astra R2 regressions


class FakeClock:
    def __init__(self, t: float = 100.0) -> None:
        self.t = t

    def __call__(self) -> float:
        return self.t

    def advance(self, dt: float) -> None:
        self.t += dt


class FakeLeaseStore:
    """In-memory voter KV with the server's `?if_mod_rev=` CAS semantics and its atomic
    Lease fence (`&fence_key=<lease>&fence_mod_rev=<token>`: checked first, in the same
    critical section as the put). `fenced=False` ignores `if_mod_rev`;
    `lease_fenced=False` ignores the Lease fence (the R4 server: object RV only)."""

    def __init__(self, fenced: bool = True) -> None:
        self.rev = 0
        self.data: dict[str, tuple[str, int]] = {}
        self.lock = threading.Lock()
        self.fenced = fenced
        self.lease_fenced = True
        self.put_mode: object = None  # e.g. (504, {...}) forces a PUT answer
        self.calls: list[tuple[str, str]] = []

    def call(self, port: int, method: str, path: str, body: bytes = b"",
             timeout: float = 1.0) -> object:
        with self.lock:
            self.calls.append((method, path))
            if method == "GET":
                key = path[len("/kv/"):]
                if key not in self.data:
                    return 404, {"error": "not found", "revision": self.rev}
                v, r = self.data[key]
                return 200, {"key": key, "value": v, "mod_rev": r, "revision": self.rev}
            if self.put_mode is not None:
                return self.put_mode
            key, _, q = path[len("/kv/"):].partition("?")
            params = dict(kv.split("=", 1) for kv in q.split("&") if "=" in kv)
            want = int(params["if_mod_rev"]) if "if_mod_rev" in params else None
            cur = self.data.get(key)
            if self.lease_fenced and "fence_key" in params:
                fcur = self.data.get(params["fence_key"])
                if fcur is None or fcur[1] != int(params["fence_mod_rev"]):
                    return 409, {"error": "conflict", "fenced": True,
                                 "mod_rev": None if fcur is None else fcur[1]}
            if self.fenced and want is not None:
                if (want == 0 and cur is not None) or (want > 0 and (cur is None or cur[1] != want)):
                    return 409, {"error": "conflict", "revision": self.rev,
                                 "mod_rev": None if cur is None else cur[1]}
            self.rev += 1
            self.data[key] = (body.decode(), self.rev)
            return 200, {"revision": self.rev, "node": port}


def _elector(store: FakeLeaseStore, clock: FakeClock, ident: str, lease: float = 4.0,
             renew: float = 3.0) -> "mod.LeaseElector":
    return mod.LeaseElector("kube-scheduler", ident, {1: 1}, lease_duration=lease,
                            renew_deadline=renew, retry_period=0.5, call=store.call,
                            clock=clock)


class TestLeaseFencing(unittest.TestCase):
    """P1-1: scheduler/controller Lease election + fencing semantics and proof."""

    def test_takeover_only_after_expiry_and_deposed_stale_renew_is_fenced(self) -> None:
        store, clk = FakeLeaseStore(), FakeClock()
        a, b = _elector(store, clk, "sched-a"), _elector(store, clk, "sched-b")
        a.step()
        self.assertTrue(a.leading)
        b.step()
        self.assertFalse(b.leading, "a held lease must not be taken")
        for _ in range(10):
            clk.advance(0.5)
            a.step()
            b.step()
            self.assertTrue(a.leading)
            self.assertFalse(b.leading)
        last_renew = a.renew_sent_at
        # `a` stalls (SIGSTOP / GC pause): no more steps.
        clk.advance(3.9)
        b.step()
        self.assertFalse(b.leading, "takeover before leaseDurationSeconds expiry")
        clk.advance(0.2)
        b.step()
        self.assertTrue(b.leading)
        self.assertEqual(len(b.takeovers), 1)
        self.assertGreaterEqual(b.takeovers[0]["sent"] - (last_renew or 0.0), 4.0)
        # `a` resumes: its renew deadline passed, it steps down without writing.
        writes_before = len(store.calls)
        a.step()
        self.assertFalse(a.leading)
        self.assertEqual([m for m, _ in store.calls[writes_before:]], ["GET"])
        r = a.stale_renew()
        self.assertIsNotNone(r)
        if r is not None:
            self.assertEqual(r[0], 409, "stale-RV renew of the deposed holder must be fenced")
        self.assertEqual(a.read()[0] if a.read() else None, "sched-b")
        proof = mod.verify_lease_fencing({"kube-scheduler": [a, b]}, 4.0, 100.0, now=clk())
        self.assertEqual(proof["violations"], [])
        lease = proof["leases"]["kube-scheduler"]
        self.assertEqual(lease["overlaps"], 0)
        self.assertEqual(lease["holders"], ["sched-a", "sched-b"])
        self.assertGreaterEqual(lease["min_takeover_gap_seconds"], 4.0)
        a_end = lease["intervals"][0][2]
        b_start = lease["intervals"][1][1]
        self.assertLessEqual(a_end, b_start)

    def test_proof_flags_overlap_and_premature_takeover(self) -> None:
        store, clk = FakeLeaseStore(), FakeClock()
        a = _elector(store, clk, "sched-a")
        rogue = _elector(store, clk, "sched-b", lease=0.0, renew=0.0)
        rogue.renew_deadline = 3.0
        a.step()
        clk.advance(0.5)
        rogue.step()  # takes over immediately (ignores lease expiry)
        self.assertTrue(rogue.leading)
        clk.advance(0.5)
        a.step()  # optimistic renew on its cached RV: fenced with 409 -> steps down
        self.assertFalse(a.leading)
        self.assertEqual(a.conflicts, 1)
        proof = mod.verify_lease_fencing({"kube-scheduler": [a, rogue]}, 4.0, 100.0, now=clk())
        text = " ".join(proof["violations"])
        self.assertIn("overlapping active leases", text)
        self.assertIn("leaseDurationSeconds", text)
        self.assertEqual(proof["leases"]["kube-scheduler"]["overlaps"], 1)

    def test_unknown_renew_outcome_never_extends_entitlement(self) -> None:
        store, clk = FakeLeaseStore(), FakeClock()
        a = _elector(store, clk, "sched-a")
        a.step()
        valid_until = a.valid_until
        store.put_mode = (504, {"error": "write deadline exceeded (outcome unknown)"})
        while clk() < valid_until - 0.25:
            clk.advance(0.5)
            a.step()
            if clk() < valid_until:
                self.assertTrue(a.leading)
        clk.advance(0.5)
        a.step()
        self.assertFalse(a.leading)
        self.assertEqual(a.valid_until, valid_until)
        self.assertEqual(a.intervals[-1][1], valid_until, "window closes at the renew deadline")
        self.assertTrue(a.unacked_writes)

    def test_guarded_put_is_never_resent_after_unknown_outcome(self) -> None:
        calls: list[tuple[int, str]] = []

        def none(port: int, method: str, path: str, body: bytes = b"",
                 timeout: float = 1.0) -> object:
            calls.append((port, method))
            return None

        e = mod.LeaseElector("kube-scheduler", "x", {1: 11, 2: 12, 3: 13}, lease_duration=4,
                             renew_deadline=3, retry_period=0.5, call=none)
        self.assertIsNone(e._send("PUT", "/kv/k?if_mod_rev=5", b"{}"))
        self.assertEqual(len(calls), 1, "an unknown-outcome guarded PUT was re-sent")
        calls.clear()
        self.assertIsNone(e._send("GET", "/kv/k"))
        self.assertEqual(len(calls), 3, "a failed read must try every voter")

    def test_follows_503_leader_hint_for_guarded_put(self) -> None:
        store = FakeLeaseStore()

        def call(port: int, method: str, path: str, body: bytes = b"",
                 timeout: float = 1.0) -> object:
            if method == "PUT" and port != 13:
                return 503, {"error": "not the raft leader", "leader": 3}
            return store.call(port, method, path, body, timeout)

        e = mod.LeaseElector("kube-scheduler", "x", {1: 11, 2: 12, 3: 13}, lease_duration=4,
                             renew_deadline=3, retry_period=0.5, call=call)
        e.step()
        self.assertTrue(e.leading)
        self.assertEqual(e.leader_hint, 3)

    def test_malformed_lease_ack_kills_elector_and_fails_proof(self) -> None:
        def bad(port: int, method: str, path: str, body: bytes = b"",
                timeout: float = 1.0) -> object:
            return (404, {"error": "not found"}) if method == "GET" else (200, {"revision": "x"})

        e = mod.LeaseElector("kube-scheduler", "x", {1: 1}, lease_duration=4,
                             renew_deadline=3, retry_period=0.01, call=bad)
        e.start()
        deadline = time.monotonic() + 5
        while not e.worker_errors and time.monotonic() < deadline:
            time.sleep(0.01)
        e.stop()
        self.assertTrue(any("ValueError" in w for w in e.worker_errors), e.worker_errors)
        proof = mod.verify_lease_fencing({"kube-scheduler": [e]}, 4.0, 0.0)
        self.assertTrue(any("elector failed" in v for v in proof["violations"]))

    def test_lease_record_round_trips_and_parse_rejects_malformed(self) -> None:
        raw = mod.lease_record("kube-scheduler", "sched-a", 4, 2, 1.5, 2.25).decode()
        rec = json.loads(raw)
        self.assertEqual(rec["apiVersion"], "coordination.k8s.io/v1")
        self.assertEqual(rec["kind"], "Lease")
        self.assertEqual(rec["spec"]["leaseDurationSeconds"], 4)
        self.assertEqual(mod.parse_lease({"value": raw, "mod_rev": 9}), ("sched-a", 9, 2))
        for bad in (None, {"value": raw}, {"value": raw, "mod_rev": True},
                    {"value": "{}", "mod_rev": 3}, {"value": 5, "mod_rev": 3},
                    {"value": "not json", "mod_rev": 3}):
            with self.assertRaises(ValueError):
                mod.parse_lease(bad)

    def test_lease_overlaps_and_timing_validation(self) -> None:
        ivs = [("a", 0.0, 1.0), ("b", 1.0, 2.0), ("a", 2.5, 3.0), ("b", 2.9, 4.0)]
        self.assertEqual(mod.lease_overlaps(ivs), [("a", 2.5, 3.0, "b", 2.9, 4.0)])
        a = mod.parse_args(["--bin-dir", "/x"])
        self.assertLess(a.lease_retry_period_seconds, a.lease_renew_deadline_seconds)
        self.assertLess(a.lease_renew_deadline_seconds, a.lease_duration_seconds)
        for bad in (["--lease-renew-deadline-seconds", "4"],
                    ["--lease-retry-period-seconds", "3"],
                    ["--lease-retry-period-seconds", "0"]):
            with self.assertRaises(SystemExit):
                with mock.patch("sys.stderr", new_callable=io.StringIO):
                    mod.parse_args(["--bin-dir", "/x", *bad])
        self.assertIn("lease-fencing", mod.ALL_SCENARIOS)
        self.assertIn("lease-fencing", mod.REQUIRED_GATE_SCENARIOS)


def _full_report() -> dict:
    return {"passed": True,
            "scenarios": [{"name": n, "passed": True} for n in mod.ALL_SCENARIOS],
            "server_evidence": {"ok": True}, "global_verified": True,
            "lease_fencing": {"proved": True}, "teardown_clean": True,
            "work_dir_removed": True, "summary": {"dual_leader_terms": {}},
            "settings": {"stall_seconds": 2.0, "stall_p95_ms": 250.0}}


class TestGateEligibility(unittest.TestCase):
    """P1-2: diagnostic vs gate-eligible runs."""

    def test_full_run_counts_for_gate(self) -> None:
        args = mod.parse_args(["--bin-dir", "/x"])
        rep = _full_report()
        mod.finalize_verdict(rep, args, None)
        self.assertTrue(rep["counts_for_gate"])
        self.assertEqual(rep["gate_exclusions"], [])
        self.assertEqual(rep["exit_code"], 0)
        self.assertEqual(rep["verdict"], "gate-pass")
        self.assertTrue(all(rep["exit_criteria"].values()), rep["exit_criteria"])

    def test_partial_or_loosened_runs_are_diagnostic_only(self) -> None:
        cases = [
            (["--scenarios", "process-stall"], lambda r: r.update(
                scenarios=[{"name": "process-stall", "passed": True}]), "'leader-kill'"),
            (["--stall-seconds", "1.0"], None, "--stall-seconds"),
            (["--stall-p95-ms", "300"], None, "--stall-p95-ms"),
            (["--failover-sla-seconds", "9"], None, "--failover-sla-seconds"),
            (["--partition-seconds", "0.5"], None, "--partition-seconds"),
            (["--raft-tick-ms", "200"], None, "--raft-tick-ms"),
            ([], lambda r: r.update(server_evidence={"ok": False}), "evidence"),
            ([], lambda r: r.pop("server_evidence"), "evidence"),
            ([], lambda r: r.update(global_verified=False), "global verification"),
            ([], lambda r: r.update(teardown_clean=False), "teardown"),
            ([], lambda r: r.update(work_dir_removed=False), "work dir"),
            ([], lambda r: r.update(lease_fencing={"proved": False}), "lease-fencing"),
            ([], lambda r: r["scenarios"].__setitem__(0, {"name": "leader-kill",
                                                          "passed": False}), "'leader-kill'"),
        ]
        for extra, mutate, needle in cases:
            args = mod.parse_args(["--bin-dir", "/x", *extra])
            rep = _full_report()
            if mutate is not None:
                mutate(rep)
            mod.finalize_verdict(rep, args, None)
            self.assertFalse(rep["counts_for_gate"], extra or needle)
            self.assertTrue(any(needle in x for x in rep["gate_exclusions"]),
                            (needle, rep["gate_exclusions"]))
            if rep["passed"]:
                self.assertEqual(rep["exit_code"], mod.EXIT_NOT_GATE_ELIGIBLE)
                self.assertEqual(rep["verdict"], "diagnostic-pass")
        args = mod.parse_args(["--bin-dir", "/x", "--scenarios", "partition", "--diagnostic"])
        rep = _full_report()
        rep["scenarios"] = [{"name": "partition", "passed": True}]
        mod.finalize_verdict(rep, args, None)
        self.assertFalse(rep["counts_for_gate"])
        self.assertEqual(rep["exit_code"], 0)

    def test_failed_or_interrupted_runs_never_count(self) -> None:
        args = mod.parse_args(["--bin-dir", "/x"])
        rep = _full_report()
        rep["passed"] = False
        mod.finalize_verdict(rep, args, None)
        self.assertFalse(rep["counts_for_gate"])
        self.assertEqual(rep["exit_code"], 1)
        rep = _full_report()
        sig = mod.SignalCoordinator()
        sig.pending = int(signal.SIGTERM)
        mod.finalize_verdict(rep, args, sig)
        self.assertFalse(rep["passed"])
        self.assertFalse(rep["counts_for_gate"])
        self.assertEqual(rep["interrupted_signal"], int(signal.SIGTERM))
        self.assertEqual(rep["exit_code"], 128 + int(signal.SIGTERM))


class TestMinorityReadFencing(unittest.TestCase):
    """P1-3: an isolated leader must never give a definitive linearizable answer."""

    def test_only_retriable_unavailability_counts_as_fenced(self) -> None:
        self.assertTrue(mod.read_fenced(None))
        for st in (503, 504):
            self.assertTrue(mod.read_fenced((st, {"error": "x"})), st)
        for st in (200, 201, 204, 301, 304, 400, 404, 409, 500):
            self.assertFalse(mod.read_fenced((st, None)), st)
            with self.assertRaises(mod.GateError):
                mod.check_minority_read_fenced("k", (st, {"error": "not found"}))
        mod.check_minority_read_fenced("k", (503, None))


class TestProxyRace(unittest.TestCase):
    """P1-4: an isolate() racing the relay registration must drop the connection."""

    def test_isolate_between_upstream_connect_and_registration_drops_pair(self) -> None:
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen(8)
        ups: "queue.Queue[socket.socket]" = queue.Queue()

        def accept() -> None:
            while True:
                try:
                    c, _ = srv.accept()
                except OSError:
                    return
                ups.put(c)

        threading.Thread(target=accept, daemon=True).start()
        parked, release = threading.Event(), threading.Event()

        def hook() -> None:
            parked.set()
            release.wait(10)

        link = mod.Link(srv.getsockname()[1], before_register=hook)
        client = None
        up = None
        try:
            client = socket.create_connection(("127.0.0.1", link.port), timeout=5)
            self.assertTrue(parked.wait(5), "relay never reached the registration window")
            up = ups.get(timeout=5)
            link.set_blocked(True)  # the concurrent isolate()
            release.set()
            client.settimeout(5)
            up.settimeout(5)
            try:
                client.sendall(b"ping")
            except OSError:
                pass
            self.assertTrue(_closed_by_peer(client), "client half survived the partition")
            self.assertTrue(_closed_by_peer(up), "upstream half survived the partition")
            self.assertEqual(link.registered(), 0)
            self.assertEqual(link.accepted, 0)
            self.assertGreaterEqual(link.refused, 1)
        finally:
            release.set()
            for s_ in (client, up):
                if s_ is not None:
                    s_.close()
            link.close()
            srv.close()


def _closed_by_peer(s: socket.socket) -> bool:
    try:
        return s.recv(16) == b""
    except (ConnectionResetError, BrokenPipeError, ConnectionAbortedError):
        return True
    except OSError:
        return False


class TestFixedStallSchedule(unittest.TestCase):
    """P1-5: the SIGCONT deadline is fixed before SIGSTOP and never extended."""

    def test_leader_stall_resumes_on_schedule_without_failover(self) -> None:
        fc = FakeCluster(leader=1)
        try:
            with tempfile.TemporaryDirectory() as d:
                c = mod.Cluster(pathlib.Path("/bin/true"), pathlib.Path(d))
                for i, v in fc.voters.items():
                    c.voters[i].client_port = v.port
                events: list[tuple[str, int, float]] = []
                c.wait_leader = lambda among, timeout=20.0, exclude=None: 1  # type: ignore
                c.agreed_leader = lambda among, timeout=2.0: 0  # type: ignore  # never re-elects
                c.sigstop = lambda i: events.append(("stop", i, time.monotonic()))  # type: ignore
                c.sigcont = lambda i: events.append(("cont", i, time.monotonic()))  # type: ignore
                c.status = lambda i, timeout=2.0: {"role": "follower"}  # type: ignore
                c.wait_converged = lambda *a, **k: 0.0  # type: ignore
                # raft_tick_ms=1: derived budget 1.04 s > --stall-seconds 0.4, so the
                # leader is held for the derived window, never the shorter stall.
                args = mod.parse_args(["--bin-dir", d, "--stall-seconds", "0.4",
                                       "--raft-tick-ms", "1",
                                       "--warmup-seconds", "0.15", "--settle-seconds", "0.05"])
                window = mod.leader_stall_window_seconds(0.4, 1)
                self.assertAlmostEqual(window, 1.04)
                ctx = mod.Ctx(c, args)
                with self.assertRaises(mod.GateError):
                    mod.scenario_leader_stall(ctx)
                kinds = [e[0] for e in events]
                self.assertEqual(kinds, ["stop", "cont"])
                held = events[1][2] - events[0][2]
                self.assertGreaterEqual(held, window - 0.02)
                self.assertLess(held, window + mod.MAX_RESUME_LATENESS_SECONDS,
                                "SIGCONT was delayed past the fixed stall deadline")
        finally:
            fc.close()

    def test_observe_leader_stall_never_counts_events_after_resume(self) -> None:
        class StubC:
            def __init__(self, elect_at: float) -> None:
                self.elect_at = elect_at

            def agreed_leader(self, among: list, timeout: float = 2.0) -> int:
                return 2 if time.monotonic() >= self.elect_at else 0

        t0 = time.monotonic()
        resume_at = t0 + 0.3
        late = mod.WriteRecord("k", "v", 1, 2, t0 + 0.1, 400.0, 1)  # acked after resume_at
        wl = mod.Workload({1: 1, 2: 2, 3: 3}, "p", acked=[late])
        elected, ack = mod.observe_leader_stall(StubC(t0 + 0.05), wl, 1, t0, resume_at)
        self.assertIsNotNone(elected)
        self.assertIsNone(ack, "an ack after the scheduled SIGCONT must not count")
        self.assertLess(time.monotonic() - resume_at, mod.MAX_RESUME_LATENESS_SECONDS)
        t0 = time.monotonic()
        elected, ack = mod.observe_leader_stall(StubC(t0 + 10.0), wl, 1, t0, t0 + 0.2)
        self.assertIsNone(elected)
        self.assertLess(time.monotonic() - (t0 + 0.2), mod.MAX_RESUME_LATENESS_SECONDS)

    def test_verify_leader_stall_uses_the_fixed_budget(self) -> None:
        ok = {"leader_after": 2, "stalled_voter": 1, "election_seconds": 1.2,
              "first_majority_ack_seconds": 1.5}
        mod.verify_leader_stall(ok, 2.0, 2.0)
        for bad in ({"election_seconds": None}, {"election_seconds": 2.5},
                    {"first_majority_ack_seconds": None},
                    {"first_majority_ack_seconds": 4.0}, {"leader_after": 1},
                    {"scheduled_stall_seconds": 1.9}):
            m = dict(ok)
            m.update(bad)
            with self.assertRaises(mod.GateError):
                mod.verify_leader_stall(m, 2.0, 2.0)
        # A window shorter than the budget is a harness misconfiguration, never a PASS.
        with self.assertRaises(mod.GateError):
            mod.verify_leader_stall(ok, 2.0, 1.9)


class TestLeaderStallBudget(unittest.TestCase):
    """B2: the leader-stall election deadline / SIGSTOP window derive from the Raft
    tick (PreVote dropped under the stopped leader's lease + a full randomized retry,
    as in etcd-raft), never from `--stall-seconds` / `--failover-sla-seconds`."""

    def test_mirrors_rk_raft_store_node_config(self) -> None:
        self.assertEqual(mod.RAFT_ELECTION_TICKS, 10)
        self.assertEqual(mod.DEFAULT_RAFT_TICK_MS, 100)
        self.assertEqual(mod.LEADER_STALL_SLACK_SECONDS, 1.0)

    def test_derived_budget_for_default_and_custom_ticks(self) -> None:
        for tick, emax, budget in ((100, 2.0, 5.0), (50, 1.0, 3.0), (200, 4.0, 9.0),
                                   (25, 0.5, 2.0), (1, 0.02, 1.04)):
            self.assertAlmostEqual(mod.election_max_seconds(tick), emax, msg=tick)
            self.assertAlmostEqual(mod.leader_stall_budget_seconds(tick), budget, msg=tick)
        self.assertAlmostEqual(mod.leader_stall_budget_seconds(100, election_ticks=5), 3.0)

    def test_window_is_never_shorter_than_stall_or_budget(self) -> None:
        self.assertEqual(mod.leader_stall_window_seconds(2.0, 100), 5.0)
        self.assertEqual(mod.leader_stall_window_seconds(2.0, 50), 3.0)
        self.assertEqual(mod.leader_stall_window_seconds(7.5, 100), 7.5)
        self.assertEqual(mod.leader_stall_window_seconds(2.0, 25), 2.0)

    def test_regression_prevote_retry_failover_passes_within_derived_budget(self) -> None:
        a = mod.parse_args(["--bin-dir", "/x"])
        budget = mod.leader_stall_budget_seconds(a.raft_tick_ms)
        window = mod.leader_stall_window_seconds(a.stall_seconds, a.raft_tick_ms)
        self.assertEqual((budget, window), (5.0, 5.0))
        m = {"leader_after": 2, "stalled_voter": 1, "election_seconds": 2.8,
             "first_majority_ack_seconds": 3.1, "scheduled_stall_seconds": window}
        mod.verify_leader_stall(m, budget, window)
        # The pre-fix fixed 2 s window (min(stall, SLA)) rejects the same legal failover.
        with self.assertRaises(mod.GateError):
            mod.verify_leader_stall(m, min(a.stall_seconds, a.failover_sla_seconds),
                                    a.stall_seconds)

    def test_exceeding_the_derived_budget_still_fails(self) -> None:
        ok = {"leader_after": 2, "stalled_voter": 1, "election_seconds": 2.8,
              "first_majority_ack_seconds": 3.1, "scheduled_stall_seconds": 5.0}
        for bad in ({"election_seconds": 5.2}, {"first_majority_ack_seconds": 5.2},
                    {"election_seconds": None}, {"first_majority_ack_seconds": None},
                    {"leader_after": 1}, {"leader_after": 0},
                    {"scheduled_stall_seconds": 2.0}):
            m = dict(ok)
            m.update(bad)
            with self.assertRaises(mod.GateError, msg=bad):
                mod.verify_leader_stall(m, 5.0, 5.0)
        # A custom tick scales the budget both ways: 50 ms -> 3.0 s.
        tight = dict(ok, election_seconds=3.2, first_majority_ack_seconds=3.3,
                     scheduled_stall_seconds=3.0)
        with self.assertRaises(mod.GateError):
            mod.verify_leader_stall(tight, mod.leader_stall_budget_seconds(50),
                                    mod.leader_stall_window_seconds(2.0, 50))

    def test_leader_stall_ignores_the_failover_sla(self) -> None:
        captured: dict = {}

        def fake_stall(ctx, name, target, how, stall_seconds=None):  # type: ignore
            captured.update(name=name, target=target, how=how, stall_seconds=stall_seconds)
            return None, {"leader_after": 3, "stalled_voter": 1, "election_seconds": 4.1,
                          "first_majority_ack_seconds": 4.4,
                          "scheduled_stall_seconds": stall_seconds}

        a = mod.parse_args(["--bin-dir", "/x", "--failover-sla-seconds", "3"])
        with mock.patch.object(mod, "_stall", fake_stall):
            m = mod.scenario_leader_stall(mod.Ctx(None, a))  # type: ignore[arg-type]
        self.assertEqual(captured, {"name": "leader-stall", "target": "leader",
                                    "how": "sigstop", "stall_seconds": 5.0})
        self.assertEqual(m["leader_stall_budget_seconds"], 5.0)
        self.assertEqual(m["leader_stall_window_seconds"], 5.0)
        self.assertEqual(m["election_max_seconds"], 2.0)
        self.assertEqual(m["raft_tick_ms"], 100)
        late = {"leader_after": 3, "stalled_voter": 1, "election_seconds": 5.2,
                "first_majority_ack_seconds": 5.3}
        with mock.patch.object(mod, "_stall", lambda *x, **k: (None, dict(late))):
            with self.assertRaises(mod.GateError):
                mod.scenario_leader_stall(mod.Ctx(None, a))  # type: ignore[arg-type]

    def test_other_scenarios_keep_their_deadlines(self) -> None:
        captured: list = []

        def fake_stall(ctx, name, target, how, stall_seconds=None):  # type: ignore
            captured.append((name, target, how, stall_seconds))
            return None, {}

        a = mod.parse_args(["--bin-dir", "/x"])
        with mock.patch.object(mod, "_stall", fake_stall):
            mod.scenario_process_stall(mod.Ctx(None, a))  # type: ignore[arg-type]
        # process-stall still stalls for exactly --stall-seconds (no override).
        self.assertEqual(captured, [("process-stall", "follower", "sigstop", None)])
        self.assertEqual(a.stall_seconds, mod.GATE_MIN_STALL_SECONDS)
        self.assertEqual(a.failover_sla_seconds, 5.0)
        self.assertLessEqual(a.failover_sla_seconds, mod.GATE_MAX_FAILOVER_SLA_SECONDS)

    def test_leader_kill_still_enforces_failover_sla(self) -> None:
        def fake_run(ctx, name, fault):  # type: ignore
            return None, {"election_seconds": 3.2, "first_ack_after_kill_seconds": 3.3}

        a = mod.parse_args(["--bin-dir", "/x", "--failover-sla-seconds", "3"])
        ctx = mod.Ctx(None, a)  # type: ignore[arg-type]
        with mock.patch.object(mod, "run_with_workload", fake_run):
            with self.assertRaisesRegex(mod.GateError, r"leader-kill: re-election took 3.2s"):
                mod.scenario_leader_kill(ctx)

    def test_defaults_are_gate_eligible_and_slow_tick_is_not(self) -> None:
        a = mod.parse_args(["--bin-dir", "/x"])
        ok, ex = mod.gate_eligibility(_full_report(), a)
        self.assertTrue(ok, ex)
        a = mod.parse_args(["--bin-dir", "/x", "--raft-tick-ms", "200"])
        ok, ex = mod.gate_eligibility(_full_report(), a)
        self.assertFalse(ok)
        self.assertTrue(any("--raft-tick-ms 200" in x and "9.0s" in x for x in ex), ex)

    def test_run_sh_parses_and_passes_no_loosening_defaults(self) -> None:
        sh = TOOLS_DIR / "run.sh"
        r = subprocess.run(["bash", "-n", str(sh)], capture_output=True, check=False)
        self.assertEqual(r.returncode, 0, r.stderr)
        code = "\n".join(ln for ln in sh.read_text().splitlines()
                         if not ln.lstrip().startswith("#"))
        self.assertIn('exec python3 "$script_dir/test_ha_chaos.py" "$@"', code)
        for flag in ("--raft-tick-ms", "--stall-seconds", "--failover-sla-seconds",
                     "--stall-p95-ms", "--partition-seconds"):
            self.assertNotIn(flag, code, f"run.sh must not override {flag}")


class _StubVoter:
    alive = True


class _StubGlobalCluster:
    """`statuses` / `items` are either fixed or a list of successive polls (the last
    one repeats); `items[i][prefix]` is voter i's local view under `prefix`."""

    def __init__(self, statuses: object, items: object = None) -> None:
        self.status_polls = statuses if isinstance(statuses, list) else [statuses]
        self.item_polls = items if isinstance(items, list) else [items or {}]
        self.polls = 0
        self.voters = {i: _StubVoter() for i in mod.VOTER_IDS}

    def _cur(self, polls: list) -> dict:
        return polls[min(self.polls, len(polls) - 1)]

    def local_items(self, i: int, prefix: str) -> object:
        view = self._cur(self.item_polls).get(i, {})
        return dict(view.get(prefix, {})) if isinstance(view, dict) else None

    def status(self, i: int, timeout: float = 2.0) -> object:
        st = self._cur(self.status_polls).get(i)
        if i == mod.VOTER_IDS[-1]:
            self.polls += 1  # one full poll = every voter's status read once
        return st


def _observer(samples: list) -> "mod.LeaderObserver":
    obs = mod.LeaderObserver(None)
    for node, st in samples:
        obs.record(node, st)
    return obs


class TestVerifyGlobal(unittest.TestCase):
    """P1-6: missing observations must never satisfy global verification."""

    def _ctx(self, statuses: object, items: object = None) -> "mod.Ctx":
        return mod.Ctx(_StubGlobalCluster(statuses, items), mod.parse_args(["--bin-dir", "/x"]))

    def _verify(self, ctx: "mod.Ctx", obs: "mod.LeaderObserver") -> dict:
        return mod.verify_global(ctx, obs, timeout=0.3, poll=0.01)

    def test_complete_evidence_passes(self) -> None:
        good = {i: {"revision": 42} for i in mod.VOTER_IDS}
        obs = _observer([(1, {"role": "leader", "term": 3}), (2, {"role": "follower", "term": 3})])
        out = self._verify(self._ctx(good), obs)
        self.assertEqual(out["final_revisions"], {1: 42, 2: 42, 3: 42})

    def test_missing_or_malformed_evidence_fails(self) -> None:
        good_obs = _observer([(1, {"role": "leader", "term": 3})])
        for statuses in ({}, {1: {"revision": 5}, 2: {"revision": 5}},
                         {i: {} for i in mod.VOTER_IDS},
                         {i: {"revision": None} for i in mod.VOTER_IDS},
                         {i: {"revision": 0} for i in mod.VOTER_IDS},
                         {i: {"revision": True} for i in mod.VOTER_IDS},
                         {1: {"revision": 5}, 2: {"revision": 5}, 3: {"revision": 6}}):
            with self.assertRaises(mod.GateError, msg=str(statuses)):
                self._verify(self._ctx(statuses), good_obs)
        good = {i: {"revision": 42} for i in mod.VOTER_IDS}
        bad_observers = [
            _observer([]),
            _observer([(1, {"role": "follower", "term": 3})]),
            _observer([(1, {"role": "leader", "term": 0})]),
        ]
        dead = _observer([(1, {"role": "leader", "term": 3})])
        dead.worker_errors.append("leader observer died: ValueError")
        bad_observers.append(dead)
        for obs in bad_observers:
            with self.assertRaises(mod.GateError):
                self._verify(self._ctx(good), obs)


class TestWorkerDeath(unittest.TestCase):
    """P1-7: a background worker dying must fail the gate."""

    def test_malformed_ack_kills_writer_and_fails_verify_workload(self) -> None:
        def call(port: int, method: str, path: str, body: bytes = b"",
                 timeout: float = 1.0) -> object:
            if method == "PUT":
                return 200, {"revision": "not-a-number"}
            return 200, {"value": "v0", "mod_rev": 1}

        wl = mod.Workload({1: 1}, "p", call=call, probe_every=0)
        # An earlier successful write must not mask the writer's death.
        wl.acked.append(mod.WriteRecord("p/w-x", "v", 1, 1, 0.0, 1.0, 1))
        wl.start()
        deadline = time.monotonic() + 5
        while not wl.worker_errors and time.monotonic() < deadline:
            time.sleep(0.01)
        wl.stop()
        self.assertTrue(any("ValueError" in e for e in wl.worker_errors), wl.worker_errors)
        with self.assertRaises(mod.GateError):
            mod.verify_workload("unit", wl)

    def test_premature_exit_and_prober_death_are_recorded(self) -> None:
        wl = mod.Workload({1: 1}, "p", probe_every=0)
        wl._run = lambda: None  # type: ignore[method-assign]
        wl.start()
        time.sleep(0.1)
        wl.stop()
        self.assertTrue(any("prematurely" in e for e in wl.worker_errors), wl.worker_errors)
        with self.assertRaises(mod.GateError):
            mod.verify_workload("unit", wl)

        wl2 = mod.Workload({1: 1, 2: 2}, "p", probe_every=1,
                           call=lambda *a, **k: (200, {"revision": 1}))
        wl2.acked.append(mod.WriteRecord("p/w-x", "v", 1, 1, 0.0, 1.0, 1))

        def boom(rec: object) -> None:
            raise RuntimeError("probe exploded")

        wl2.probe = boom  # type: ignore[method-assign]
        wl2._run = lambda: wl2._stop.wait(5)  # type: ignore[method-assign]
        wl2.start()
        deadline = time.monotonic() + 5
        while not wl2.worker_errors and time.monotonic() < deadline:
            time.sleep(0.01)
        wl2.stop()
        self.assertTrue(any("prober" in e and "RuntimeError" in e for e in wl2.worker_errors))

    def test_observer_thread_death_is_recorded(self) -> None:
        class BadStatus:
            def status(self, i: int, timeout: float = 1.0) -> dict:
                return {"role": "leader", "term": "three"}

        obs = mod.LeaderObserver(BadStatus(), period=0.01)
        obs.start()
        deadline = time.monotonic() + 5
        while not obs.worker_errors and time.monotonic() < deadline:
            time.sleep(0.01)
        obs.stop()
        self.assertTrue(any("ValueError" in e for e in obs.worker_errors), obs.worker_errors)


_SPAWN_DRIVER = r'''
import json, os, pathlib, signal, subprocess, sys
sys.path.insert(0, sys.argv[1])
import test_ha_chaos as mod
work = pathlib.Path(sys.argv[2])
fake = work / "fake-voter"
fake.write_text("#!/bin/sh\nexec sleep 60\n")
fake.chmod(0o755)
sig = mod.SignalCoordinator()
sig.install()
c = mod.Cluster(fake, work, signals=sig)

class L:
    def __init__(self, port):
        self.port = port
    def close(self):
        pass

c.links = {(a, b): L(1) for a in mod.VOTER_IDS for b in mod.VOTER_IDS if a != b}
spawned = []
real_popen = subprocess.Popen

def popen(*a, **kw):
    p = real_popen(*a, **kw)
    spawned.append(p.pid)
    os.kill(os.getpid(), signal.SIGTERM)  # lands exactly at the Popen -> v.proc boundary
    for _ in range(200000):
        pass
    return p

mod.subprocess.Popen = popen
outcome = "none"
try:
    c.start(1)
except mod.SignalInterrupt as e:
    outcome = "interrupted:%d" % e.signum
owned = c.voters[1].proc is not None and c.voters[1].proc.pid == spawned[0]
sigign = None
try:
    for line in pathlib.Path("/proc/%d/status" % spawned[0]).read_text().splitlines():
        if line.startswith("SigIgn:"):
            sigign = int(line.split()[1], 16)
except OSError:
    pass
sig.begin_cleanup()
failures = c.teardown(reap_timeout=5.0)
try:
    os.kill(spawned[0], 0)
    alive = True
except ProcessLookupError:
    alive = False
if alive:
    os.kill(spawned[0], signal.SIGKILL)
print(json.dumps({"outcome": outcome, "owned": owned, "alive_after_teardown": alive,
                  "failures": failures, "sigign": sigign}))
'''


class TestSpawnSignalDeferral(unittest.TestCase):
    """P1-8: SIGTERM at the Popen -> ownership boundary must not orphan the child."""

    def test_sigterm_at_popen_boundary_is_deferred_until_owned(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            out = subprocess.run([sys.executable, "-c", _SPAWN_DRIVER, str(TOOLS_DIR), d],
                                 capture_output=True, timeout=60, check=False)
            self.assertEqual(out.returncode, 0, out.stderr.decode(errors="replace"))
            res = json.loads(out.stdout.decode().strip().splitlines()[-1])
            self.assertEqual(res["outcome"], f"interrupted:{int(signal.SIGTERM)}")
            self.assertTrue(res["owned"], "the child was spawned but never owned")
            self.assertFalse(res["alive_after_teardown"], "the child was orphaned")
            self.assertEqual(res["failures"], [])
            if res["sigign"] is not None:
                self.assertEqual(res["sigign"] & ((1 << (int(signal.SIGTERM) - 1))
                                                  | (1 << (int(signal.SIGINT) - 1))), 0,
                                 "children must not inherit ignored SIGTERM/SIGINT")

    def test_deferred_section_raises_once_on_exit(self) -> None:
        sig = mod.SignalCoordinator()
        with self.assertRaises(mod.SignalInterrupt):
            with sig.deferred():
                sig._handler(int(signal.SIGTERM), None)
                self.assertEqual(sig.pending, int(signal.SIGTERM))
        with sig.deferred():
            pass  # delivered once; never re-raised
        sig2 = mod.SignalCoordinator()
        sig2.begin_cleanup()
        sig2._handler(int(signal.SIGINT), None)  # recorded, not raised
        self.assertEqual(sig2.pending, int(signal.SIGINT))


class TestTeardownReaping(unittest.TestCase):
    """P1-9: never report a clean teardown for an unreaped voter; no PGID reuse."""

    def test_unreapable_voter_keeps_ownership_and_is_reported(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            c = mod.Cluster(pathlib.Path("/bin/true"), pathlib.Path(d))
            p = subprocess.Popen(["sleep", "60"])
            try:
                c.voters[2].proc = p
                c.voters[2].pgid = 999999
                with mock.patch.object(mod, "_signal_voter"), \
                        mock.patch.object(mod, "_reap", return_value=False):
                    failures = c.teardown(reap_timeout=0.01)
                self.assertEqual(len(failures), 1)
                self.assertIn("voter 2", failures[0])
                self.assertIs(c.voters[2].proc, p, "ownership must be retained")
                self.assertEqual(c.voters[2].pgid, 999999)
            finally:
                p.kill()
                p.wait()

    def test_group_signals_precede_reaping_of_the_leader(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            gfile = pathlib.Path(d) / "grandchild.pid"
            c = mod.Cluster(pathlib.Path("/bin/true"), pathlib.Path(d))
            p = subprocess.Popen(["sh", "-c", f"sleep 60 & echo $! > {gfile}; wait"],
                                 start_new_session=True)
            deadline = time.monotonic() + 5
            while not (gfile.exists() and gfile.read_text().strip()) and \
                    time.monotonic() < deadline:
                time.sleep(0.01)
            gpid = int(gfile.read_text().strip())
            c.voters[1].proc = p
            c.voters[1].pgid = p.pid
            events: list[tuple[str, object]] = []
            real_killpg, real_reap = os.killpg, mod._reap

            def killpg(pgid: int, sig: int) -> None:
                events.append(("killpg", p.returncode))
                real_killpg(pgid, sig)

            def reap(proc: object, timeout: float) -> bool:
                events.append(("reap", None))
                return real_reap(proc, timeout)  # type: ignore[arg-type]

            try:
                with mock.patch.object(mod.os, "killpg", side_effect=killpg), \
                        mock.patch.object(mod, "_reap", side_effect=reap):
                    failures = c.teardown()
                self.assertEqual(failures, [])
                first_reap = [k for k, _ in events].index("reap")
                group = [e for e in events if e[0] == "killpg"]
                self.assertGreaterEqual(len(group), 4)
                self.assertTrue(all(i < first_reap for i, e in enumerate(events)
                                    if e[0] == "killpg"), events)
                self.assertTrue(all(rc is None for _, rc in group),
                                "a group signal was sent after the leader was reaped")
                self.assertIsNotNone(p.returncode)
                self.assertIsNone(c.voters[1].proc)
                gone = False
                deadline = time.monotonic() + 5
                while time.monotonic() < deadline and not gone:
                    try:
                        st = pathlib.Path(f"/proc/{gpid}/stat").read_text()
                        gone = st.rsplit(")", 1)[1].split()[0] in ("Z", "X")
                    except OSError:
                        gone = True
                    time.sleep(0.02)
                self.assertTrue(gone, "grandchild in the voter's group survived")
            finally:
                for pid in (p.pid, gpid):
                    try:
                        os.kill(pid, signal.SIGKILL)
                    except OSError:
                        pass
                if p.returncode is None:
                    p.wait()

    def test_run_gate_fails_and_keeps_work_dir_when_teardown_fails(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            fake_bin = pathlib.Path(d) / mod.BIN_NAME
            fake_bin.write_text("#!/bin/sh\nexit 1\n")
            fake_bin.chmod(0o755)
            args = mod.parse_args(["--bin-dir", d, "--scenarios", "process-stall"])
            with mock.patch.object(mod.Cluster, "teardown",
                                   return_value=["voter 2 (pid 1) was not reaped"]):
                report = mod.run_gate(args)
            work = pathlib.Path(report["work_dir"])
            try:
                self.assertFalse(report["passed"])
                self.assertFalse(report["teardown_clean"])
                self.assertFalse(report["work_dir_removed"])
                self.assertTrue(work.exists(), "work dir must be retained")
                self.assertFalse(report["counts_for_gate"])
                self.assertNotEqual(report["exit_code"], 0)
                self.assertIn("teardown failed", report["error"])
            finally:
                shutil.rmtree(work, ignore_errors=True)


_MAIN_DRIVER = r'''
import errno, json, os, pathlib, signal, sys
sys.path.insert(0, sys.argv[1])
import test_ha_chaos as mod
mode, root = sys.argv[2], pathlib.Path(sys.argv[3])

def poke():
    os.kill(os.getpid(), signal.SIGTERM)
    for _ in range(200000):
        pass

class StubVoter:
    alive = True

class StubCluster:
    def __init__(self, binary, work, tick_ms=100, write_timeout_ms=2000, signals=None):
        self.voters = {i: StubVoter() for i in mod.VOTER_IDS}
    def bootstrap(self):
        pass
    def wait_leader(self, among, timeout=20.0, exclude=None):
        return 1
    def tail_log(self, i):
        return ""
    def teardown(self):
        if mode == "teardown":
            poke()
        return []

class StubObserver:
    def __init__(self, cluster):
        self._stop = mod.threading.Event()
    def start(self):
        pass
    def stop(self):
        pass

mod.Cluster = StubCluster
mod.LeaderObserver = StubObserver
mod.SCENARIOS = {"noop": lambda ctx: {"ok": True}}
mod.verify_global = lambda ctx, obs: {"dual_leader_terms": {}}
mod.collect_server_evidence = lambda c: {"ok": True}
real_publish = mod.publish_report
calls = []

def publish(path, text, **kw):
    calls.append(json.loads(text).get("status"))
    if mode == "publish" and len(calls) == 2:  # 1 = provisional, 2 = first final verdict
        poke()
    if mode == "enospc-final" and len(calls) == 2:
        raise OSError(errno.ENOSPC, "No space left on device")
    ok = real_publish(path, text, **kw)
    if mode == "epipe" and len(calls) == 2:
        r, w = os.pipe()
        os.close(r)
        os.dup2(w, 1)  # stdout is now a pipe without a reader: writes raise EPIPE
        os.close(w)
    if mode == "devfull" and len(calls) == 2:
        full = os.open("/dev/full", os.O_WRONLY)
        os.dup2(full, 1)  # stdout is now /dev/full: every flush raises ENOSPC
        os.close(full)
    return ok

mod.publish_report = publish

if mode == "eio-dirsync":
    import stat
    real_fsync = os.fsync

    def fsync(fd):
        # The FINAL publication's directory fsync (after the rename) fails with EIO.
        if len(calls) >= 2 and stat.S_ISDIR(os.fstat(fd).st_mode):
            raise OSError(errno.EIO, "Input/output error")
        return real_fsync(fd)

    os.fsync = fsync

if mode in ("enospc-final", "stdout", "commit", "epipe", "eio-dirsync", "devfull"):
    # Make the stub run gate-eligible: only real failure reasons stay exclusions.
    real_elig = mod.gate_eligibility

    def elig(r, a):
        _, ex = real_elig(r, a)
        ex = [e for e in ex if e == "run did not pass" or "publish" in e or "interrupt" in e]
        return (not ex), ex

    mod.gate_eligibility = elig

if mode == "commit":
    real_replace = os.replace

    def replace(src, dst):
        if len(calls) >= 2:  # the FINAL commit: SIGTERM lands inside os.replace
            poke()
        real_replace(src, dst)

    os.replace = replace

if mode == "stdout":
    class PokingStdout:
        def __init__(self, inner):
            self.inner = inner
        def write(self, text):
            if '"verdict"' in text:  # the final verdict JSON: SIGTERM mid-stdout
                poke()
            return self.inner.write(text)
        def flush(self):
            return self.inner.flush()
        def fileno(self):
            return self.inner.fileno()

    sys.stdout = PokingStdout(sys.stdout)

bindir = root / "bin"
bindir.mkdir()
b = bindir / mod.BIN_NAME
b.write_text("#!/bin/sh\n")
b.chmod(0o755)
sys.exit(mod.main(["--bin-dir", str(bindir), "--scenarios", "noop", "--diagnostic",
                   "--report-out", str(root / "report.json")]))
'''


class TestCleanupCancellation(unittest.TestCase):
    """P1-10: SIGTERM during cleanup / publication must fail the verdict (128+signum)."""

    def _run(self, mode: str) -> tuple[int, dict]:
        with tempfile.TemporaryDirectory() as d:
            out = subprocess.run([sys.executable, "-c", _MAIN_DRIVER, str(TOOLS_DIR), mode, d],
                                 capture_output=True, timeout=60, check=False)
            report = json.loads((pathlib.Path(d) / "report.json").read_text())
            leftovers = [p.name for p in pathlib.Path(d).iterdir() if p.name.endswith(".tmp")]
            self.assertEqual(leftovers, [])
            return out.returncode, report

    def test_control_run_passes_as_diagnostic(self) -> None:
        rc, rep = self._run("none")
        self.assertEqual(rc, 0)
        self.assertTrue(rep["passed"])
        self.assertFalse(rep["counts_for_gate"])
        self.assertEqual(rep["exit_code"], 0)
        self.assertNotIn("interrupted_signal", rep)

    def test_sigterm_during_teardown_fails_with_128_plus_signum(self) -> None:
        rc, rep = self._run("teardown")
        term = int(signal.SIGTERM)
        self.assertEqual(rc, 128 + term)
        self.assertFalse(rep["passed"])
        self.assertFalse(rep["counts_for_gate"])
        self.assertEqual(rep["interrupted_signal"], term)
        self.assertEqual(rep["exit_code"], 128 + term)
        self.assertTrue(rep["teardown_clean"], "cleanup must still finish completely")

    def test_sigterm_during_publication_is_republished(self) -> None:
        rc, rep = self._run("publish")
        term = int(signal.SIGTERM)
        self.assertEqual(rc, 128 + term)
        self.assertFalse(rep["passed"], "a committed PASS disagrees with the exit code")
        self.assertEqual(rep["interrupted_signal"], term)
        self.assertEqual(rep["exit_code"], rc)


class TestReportPublication(unittest.TestCase):
    """P1-11: every terminal verdict is published atomically; no stale PASS survives."""

    def test_preflight_failure_replaces_a_stale_pass(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            out = pathlib.Path(d) / "r" / "report.json"
            out.parent.mkdir()
            out.write_text('{"passed": true, "counts_for_gate": true}\n')
            empty = pathlib.Path(d) / "empty"
            empty.mkdir()
            with mock.patch("sys.stdout", new_callable=io.StringIO):
                rc = mod.main(["--bin-dir", str(empty), "--report-out", str(out)])
            self.assertEqual(rc, 1)
            rep = json.loads(out.read_text())
            self.assertFalse(rep["passed"])
            self.assertFalse(rep["counts_for_gate"])
            self.assertIn("is not an executable", rep["error"])
            self.assertEqual(rep["exit_code"], 1)
            self.assertEqual(sorted(p.name for p in out.parent.iterdir()), ["report.json"])

    def test_argument_failure_replaces_a_stale_pass(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            out = pathlib.Path(d) / "report.json"
            out.write_text('{"passed": true}\n')
            with mock.patch("sys.stderr", new_callable=io.StringIO), \
                    self.assertRaises(SystemExit) as cm:
                mod.main(["--bin-dir", d, "--scenarios", "bogus", "--report-out", str(out)])
            self.assertNotEqual(cm.exception.code, 0)
            rep = json.loads(out.read_text())
            self.assertFalse(rep["passed"])
            self.assertIn("invalid command-line arguments", rep["error"])

    def test_publish_replaces_symlink_without_following_it(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            root = pathlib.Path(d)
            victim = root / "victim.txt"
            victim.write_text("untouched\n")
            out = root / "report.json"
            out.symlink_to(victim)
            mod.publish_report(out, '{"passed": false}\n')
            self.assertFalse(out.is_symlink())
            self.assertEqual(out.read_text(), '{"passed": false}\n')
            self.assertEqual(victim.read_text(), "untouched\n")
            self.assertEqual(sorted(p.name for p in root.iterdir()),
                             ["report.json", "victim.txt"])

    def test_publish_never_follows_a_planted_temp_symlink(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            root = pathlib.Path(d)
            victim = root / "victim.txt"
            victim.write_text("untouched\n")
            out = root / "report.json"
            planted = root / f".report.json.{os.getpid()}.fixed.tmp"
            planted.symlink_to(victim)
            with mock.patch.object(mod.secrets, "token_hex", side_effect=["fixed", "other"]):
                mod.publish_report(out, "new\n")
            self.assertEqual(out.read_text(), "new\n")
            self.assertEqual(victim.read_text(), "untouched\n")
            self.assertTrue(planted.is_symlink())

    def test_directory_fsync_error_after_rename_is_raised(self) -> None:
        """R4 P1: `EIO` on the directory fsync is never swallowed."""
        import stat as stat_mod
        real_fsync = os.fsync

        def fsync(fd: int) -> None:
            if stat_mod.S_ISDIR(os.fstat(fd).st_mode):
                raise OSError(errno.EIO, "Input/output error")
            real_fsync(fd)

        with tempfile.TemporaryDirectory() as d:
            root = pathlib.Path(d)
            out = root / "report.json"
            out.write_text("old\n")
            with mock.patch.object(mod.os, "fsync", side_effect=fsync):
                with self.assertRaises(OSError) as cm:
                    mod.publish_report(out, "new\n")
            self.assertEqual(cm.exception.errno, errno.EIO)
            self.assertEqual([p.name for p in root.iterdir()], ["report.json"],
                             "no temp file may remain")
            # The provisional path fails closed on it too: the stale file is removed.
            args = mod.parse_args(["--bin-dir", d, "--report-out", str(out)])
            with mock.patch.object(mod.os, "fsync", side_effect=fsync), \
                    mock.patch.object(mod, "_stderr"):
                self.assertFalse(mod.publish_provisional(args))
            self.assertFalse(out.exists())

    def test_publish_error_removes_temp_and_keeps_previous_report(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            root = pathlib.Path(d)
            out = root / "report.json"
            out.write_text("old\n")
            with mock.patch.object(mod.os, "fsync", side_effect=OSError("disk full")):
                with self.assertRaises(OSError):
                    mod.publish_report(out, "new\n")
            self.assertEqual(out.read_text(), "old\n")
            self.assertEqual([p.name for p in root.iterdir()], ["report.json"])
            with mock.patch.object(mod.os, "replace", side_effect=OSError("EXDEV")):
                with self.assertRaises(OSError):
                    mod.publish_report(out, "new\n")
            self.assertEqual(out.read_text(), "old\n")
            self.assertEqual([p.name for p in root.iterdir()], ["report.json"])


class LeaseFakeVoters:
    """Three loopback voters over ONE linearizable CAS store; a killed / stopped /
    isolated voter answers 503 (never a definitive answer) and loses leadership."""

    def __init__(self) -> None:
        self.store = FakeLeaseStore()
        self.down: set[int] = set()
        self.leader = 1
        self.servers: dict[int, http.server.ThreadingHTTPServer] = {}
        self.ports: dict[int, int] = {}
        outer = self
        for node in mod.VOTER_IDS:
            class Handler(http.server.BaseHTTPRequestHandler):
                me = node

                def log_message(self, *args: object) -> None:
                    pass

                def _send(self, status: int, body: object) -> None:
                    raw = json.dumps(body).encode()
                    self.send_response(status)
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)

                def do_GET(self) -> None:  # noqa: N802
                    if self.me in outer.down:
                        self._send(503, {"error": "unavailable", "leader": 0})
                        return
                    self._send(*outer.store.call(self.me, "GET", self.path))  # type: ignore

                def do_PUT(self) -> None:  # noqa: N802
                    n = int(self.headers.get("Content-Length", "0"))
                    body = self.rfile.read(n)
                    if self.me in outer.down or self.me != outer.leader:
                        self._send(503, {"error": "not the raft leader",
                                         "leader": 0 if self.me in outer.down else outer.leader})
                        return
                    self._send(*outer.store.call(self.me, "PUT", self.path, body))  # type: ignore

            srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
            self.servers[node] = srv
            self.ports[node] = int(srv.server_address[1])
            threading.Thread(target=srv.serve_forever, daemon=True).start()

    def fail(self, i: int) -> None:
        self.down.add(i)
        if self.leader == i:
            self.leader = next(j for j in mod.VOTER_IDS if j not in self.down)

    def recover(self, i: int) -> None:
        self.down.discard(i)

    def wait_leader(self, among: list, timeout: float = 20.0, exclude: object = None) -> int:
        if self.leader not in among or self.leader == exclude or self.leader in self.down:
            self.leader = next(j for j in among if j != exclude and j not in self.down)
        return self.leader

    def close(self) -> None:
        for srv in self.servers.values():
            srv.shutdown()
            srv.server_close()


class TestLeaseFencingScenario(unittest.TestCase):
    """P1-1: the full `lease-fencing` scenario flow (normal, Raft-leader kill / stall /
    partition, stalled holder, partitioned holder) produces a complete fencing proof."""

    def test_scenario_proves_fencing_over_every_phase(self) -> None:
        fv = LeaseFakeVoters()
        try:
            with tempfile.TemporaryDirectory() as d:
                c = mod.Cluster(pathlib.Path("/bin/true"), pathlib.Path(d))
                for i in mod.VOTER_IDS:
                    c.voters[i].client_port = fv.ports[i]
                c.wait_leader = fv.wait_leader  # type: ignore[method-assign]
                c.sigkill = fv.fail  # type: ignore[method-assign]
                c.start = fv.recover  # type: ignore[method-assign]
                c.sigstop = fv.fail  # type: ignore[method-assign]
                c.sigcont = fv.recover  # type: ignore[method-assign]
                c.isolate = lambda i, on: fv.fail(i) if on else fv.recover(i)  # type: ignore
                args = mod.parse_args([
                    "--bin-dir", d, "--stall-seconds", "0.3", "--partition-seconds", "0.3",
                    "--lease-duration-seconds", "1", "--lease-renew-deadline-seconds", "0.6",
                    "--lease-retry-period-seconds", "0.1"])
                ctx = mod.Ctx(c, args)
                m = mod.scenario_lease_fencing(ctx)
                proof = ctx.lease_proof
                self.assertTrue(proof["proved"], proof.get("violations"))
                self.assertEqual(proof["violations"], [])
                self.assertEqual(m["overlapping_active_leases"], 0)
                self.assertEqual(m["stale_renew_statuses"], [409, 409, 409])
                # Astra R3 P1-1: after every takeover the new holder's fenced controller
                # write is accepted and the deposed holder's delayed one is rejected.
                self.assertEqual(m["fenced_write_statuses"], [200] * 6)
                self.assertEqual(m["stale_fenced_write_statuses"], [409, 409, 409])
                for n in mod.LEASE_NAMES:
                    key = mod.FENCED_KEY_PREFIX + n
                    self.assertEqual(ctx.acked_total[key], fv.store.data[key][0],
                                     "the last accepted fenced write must be what is stored")
                self.assertEqual(m["phases"], [
                    "steady", "raft-leader-kill", "raft-leader-stall", "raft-leader-partition",
                    "holder-stall/kube-scheduler", "holder-stall/kube-controller-manager",
                    "holder-partition"])
                for n in mod.LEASE_NAMES:
                    lease = proof["leases"][n]
                    self.assertGreaterEqual(len(lease["takeovers"]), 1)
                    self.assertGreaterEqual(lease["min_takeover_gap_seconds"], 1.0)
                    self.assertEqual(lease["overlaps"], 0)
                self.assertGreater(m["partitioned_holder_unacked_writes"], 0)
                rep = mod.new_report(args)
                rep["lease_fencing"] = proof
                ok, excl = mod.gate_eligibility(rep, args)
                self.assertNotIn("lease-fencing proof missing", excl)
        finally:
            fv.close()


# ============================================================ Astra R3 regressions


def _fenced_ctx() -> "mod.Ctx":
    return mod.Ctx(None, mod.parse_args(["--bin-dir", "/x"]))  # type: ignore[arg-type]


class TestFencedControllerWrite(unittest.TestCase):
    """R3 P1-1: a controller write fenced on the Lease token -- accepted from the new
    holder, rejected (409, protected key untouched) from the deposed holder."""

    def _takeover(self, store: FakeLeaseStore) -> tuple:
        clk = FakeClock()
        a, b = _elector(store, clk, "sched-a"), _elector(store, clk, "sched-b")
        a.step()
        b.step()
        self.assertTrue(a.leading)
        return clk, a, b

    def _delayed_after_takeover(self, store: FakeLeaseStore) -> tuple:
        clk, a, b = self._takeover(store)
        ctx, rec = _fenced_ctx(), []
        key = mod.FENCED_KEY_PREFIX + "kube-scheduler"
        own = mod.fenced_controller_write(ctx, a, "pre", rec)  # the holder's own write
        delayed = mod.prepare_fenced_write(a, key, "delayed")  # prepared under a's token
        self.assertEqual(delayed.token, a.held_rev)
        self.assertEqual(delayed.if_mod_rev, own[1])
        # `a` stalls; `b` takes over only after leaseDurationSeconds.
        for _ in range(10):
            clk.advance(0.5)
            b.step()
        self.assertTrue(b.leading)
        self.assertTrue(a.leading, "a is still paused: it believes it holds the lease")
        return ctx, rec, key, own, delayed, a, b

    def test_delayed_write_after_takeover_before_new_holders_write_is_rejected(self) -> None:
        """R4 P1 (Rule 4): the delayed write lands AFTER the takeover and BEFORE the new
        holder's first write (object RV unchanged): the stale Lease token alone fences it,
        in the same atomic PUT."""
        store = FakeLeaseStore()
        ctx, rec, key, own, delayed, a, b = self._delayed_after_takeover(store)
        stored_before = store.data[key]
        self.assertEqual(stored_before, (own[0].value, own[1]))
        mod.delayed_stale_fenced_write(a, delayed, "post-takeover", own, rec)
        self.assertEqual(store.data[key], stored_before, "the stale write modified the key")
        stale_puts = [p for m, p in store.calls if m == "PUT" and p.startswith(f"/kv/{key}?")]
        self.assertEqual(stale_puts[-1],
                         f"/kv/{key}?if_mod_rev={own[1]}&fence_key="
                         f"{mod.LEASE_KEY_PREFIX}kube-scheduler&fence_mod_rev={delayed.token}")
        self.assertEqual(rec[-1]["object_mod_rev_at_delivery"], own[1])
        self.assertEqual(rec[-1]["lease_mod_rev_at_delivery"], b.held_rev)
        a.step()
        self.assertFalse(a.leading)
        with self.assertRaises(mod.GateError):
            mod.prepare_fenced_write(a, key, "deposed")  # no fencing token any more
        accepted = mod.fenced_controller_write(ctx, b, "post-takeover", rec)
        self.assertGreater(accepted[0].token, delayed.token)
        self.assertEqual(store.data[key], (accepted[0].value, accepted[1]))
        self.assertEqual([(r["identity"], r["kind"], r["status"]) for r in rec],
                         [("sched-a", "holder", 200), ("sched-a", "stale", 409),
                          ("sched-b", "holder", 200)])
        self.assertEqual(ctx.acked_total[key], accepted[0].value)

    def test_object_rv_only_store_accepting_the_delayed_write_fails(self) -> None:
        """Astra R4 reproduction: a store that checks only the protected object's
        `mod_rev` returns 200 for the delayed write delivered before the new holder's
        first write -- the gate MUST fail."""
        store = FakeLeaseStore()
        ctx, rec, key, own, delayed, a, _b = self._delayed_after_takeover(store)
        store.lease_fenced = False
        with self.assertRaises(mod.GateError):
            mod.delayed_stale_fenced_write(a, delayed, "post-takeover", own, rec)
        self.assertEqual(rec[-1]["status"], 200)
        self.assertNotEqual(store.data[key][0], own[0].value, "the stale write landed")

    def test_unfenced_store_accepting_the_stale_write_fails(self) -> None:
        store = FakeLeaseStore()
        ctx, rec, key, own, delayed, a, _b = self._delayed_after_takeover(store)
        store.fenced = False
        store.lease_fenced = False
        with self.assertRaises(mod.GateError):
            mod.delayed_stale_fenced_write(a, delayed, "post-takeover", own, rec)
        self.assertEqual(rec[-1]["status"], 200)

    def test_delayed_write_after_the_new_holders_write_is_not_the_required_race(self) -> None:
        """Delivering the delayed write only after the new holder changed the object
        would let the object RV alone reject it: the harness refuses that ordering."""
        store = FakeLeaseStore()
        ctx, rec, key, own, delayed, a, b = self._delayed_after_takeover(store)
        mod.fenced_controller_write(ctx, b, "post-takeover", rec)
        n_puts = len([c for c in store.calls if c[0] == "PUT"])
        with self.assertRaises(mod.GateError):
            mod.delayed_stale_fenced_write(a, delayed, "post-takeover", own, rec)
        self.assertEqual(len([c for c in store.calls if c[0] == "PUT"]), n_puts,
                         "the delayed write must not be sent in the wrong ordering")

    def test_delayed_write_before_takeover_is_refused(self) -> None:
        store = FakeLeaseStore()
        clk, a, _b = self._takeover(store)
        ctx, rec = _fenced_ctx(), []
        key = mod.FENCED_KEY_PREFIX + "kube-scheduler"
        own = mod.fenced_controller_write(ctx, a, "pre", rec)
        delayed = mod.prepare_fenced_write(a, key, "delayed")
        with self.assertRaises(mod.GateError):
            mod.delayed_stale_fenced_write(a, delayed, "no-takeover", own, rec)
        self.assertEqual(store.data[key], (own[0].value, own[1]))


class TestLeaderStallMajorityProbe(unittest.TestCase):
    """R3 P1-2: during a 2 s SIGSTOP of the old leader, the surviving majority's ack is
    recorded through direct probe writes, not the writer stuck on the stopped leader."""

    def _run(self, survivors_ack: bool, window: float) -> tuple:
        cont = threading.Event()
        lock = threading.Lock()
        rev = [0]

        def call(port: int, method: str, path: str, body: bytes = b"",
                 timeout: float = 1.0) -> object:
            if port == 1:  # the SIGSTOPped old leader: hangs until SIGCONT / timeout
                cont.wait(timeout)
                return None
            if method != "PUT":
                return 503, {"error": "unavailable", "leader": 0}
            if survivors_ack and port == 2:
                with lock:
                    rev[0] += 1
                    return 200, {"revision": rev[0], "node": 2}
            return 503, {"error": "not the raft leader", "leader": 2 if survivors_ack else 0}

        class StubC:
            def __init__(self, at: float) -> None:
                self.at = at

            def agreed_leader(self, among: list, timeout: float = 2.0) -> int:
                return 2 if survivors_ack and time.monotonic() >= self.at else 0

        wl = mod.Workload({1: 1, 2: 2, 3: 3}, "chaos/leader-stall", call=call, probe_every=0)
        wl.leader_hint = 1  # the writer's next PUT goes to the stopped leader (4 s timeout)
        wl.start()
        try:
            time.sleep(0.05)
            t0 = time.monotonic()
            resume_at = t0 + window
            elected, first_ack = mod.observe_leader_stall(StubC(t0 + 0.3), wl, 1, t0,
                                                          resume_at)
            self.assertLess(time.monotonic() - resume_at, mod.MAX_RESUME_LATENESS_SECONDS)
            writer_acks = mod.acked_during(wl.snapshot(), t0, resume_at, exclude_node=1)
        finally:
            cont.set()
            wl.stop()
        return wl, elected, first_ack, writer_acks

    def test_surviving_majority_ack_recorded_within_two_second_sigstop(self) -> None:
        wl, elected, first_ack, writer_acks = self._run(True, 2.0)
        self.assertEqual(writer_acks, [], "the writer was not stuck on the stopped leader")
        self.assertIsNotNone(elected)
        self.assertIsNotNone(first_ack)
        self.assertLessEqual(first_ack, 2.0)
        side = wl.side_snapshot()
        self.assertTrue(side and all(r.node == 2 for r in side))
        self.assertTrue(set(r.key for r in side) <= set(wl.acked_map()),
                        "acknowledged probes must be required to converge")
        mod.verify_leader_stall({"leader_after": 2, "stalled_voter": 1,
                                 "election_seconds": elected,
                                 "first_majority_ack_seconds": first_ack}, 2.0, 2.0)

    def test_no_majority_ack_still_fails(self) -> None:
        wl, elected, first_ack, _ = self._run(False, 0.5)
        self.assertIsNone(first_ack)
        self.assertEqual(wl.side_snapshot(), [])
        with self.assertRaises(mod.GateError):
            mod.verify_leader_stall({"leader_after": 2, "stalled_voter": 1,
                                     "election_seconds": 0.3,
                                     "first_majority_ack_seconds": first_ack}, 0.5, 0.5)


class StallFakeCluster(FakeCluster):
    """`FakeCluster` whose SIGSTOPped voter HANGS every request until SIGCONT (a real
    stopped process never answers); the survivors elect voter 2 `elect_after` seconds
    after the SIGSTOP."""

    def __init__(self, elect_after: float) -> None:
        super().__init__(leader=1)
        self.elect_after = elect_after
        self.stopped: set[int] = set()
        self.resumed = threading.Event()
        self.resumed.set()
        self.events: list[tuple[str, int, float]] = []

    def put(self, node: int, key: str, value: str) -> tuple[int, object]:
        if node in self.stopped:
            self.resumed.wait(30.0)
        return super().put(node, key, value)

    def sigstop(self, i: int) -> None:
        self.events.append(("stop", i, time.monotonic()))
        self.resumed.clear()
        self.stopped.add(i)

        def elect() -> None:
            with self.lock:
                self.leader = 2

        threading.Timer(self.elect_after, elect).start()

    def sigcont(self, i: int) -> None:
        self.events.append(("cont", i, time.monotonic()))
        self.stopped.discard(i)
        self.resumed.set()

    def agreed_leader(self, among: list, timeout: float = 2.0) -> int:
        with self.lock:
            return self.leader if self.leader in among and self.leader not in self.stopped \
                else 0


class TestLeaderStallProgressCountsMajorityProbe(unittest.TestCase):
    """Astra R4 P1 (Rule 5): the writer sits on the SIGSTOPped old leader through SIGCONT
    while the majority elects and acknowledges a probe inside the 2 s window: the
    leader-stall scenario MUST pass, with the writer's latency series kept separate."""

    def test_metrics_count_probe_acks_separately_from_the_writer(self) -> None:
        t0, t1 = 10.0, 12.0
        spans = mod.WriteRecord("w1", "v1", 2, 2, 9.95, 2600.0, 2)      # acked after t1
        post = mod.WriteRecord("w2", "v2", 4, 2, 12.6, 10.0, 1)
        probe = mod.WriteRecord("chaos/leader-stall/stall-probe-0001", "p1", 3, 2,
                                10.42, 12.0, 1)                         # acked at 10.432
        old = mod.WriteRecord("chaos/leader-stall/stall-probe-0000", "p0", 1, 1,
                              10.1, 5.0, 1)                             # the stopped leader
        wl = mod.Workload({1: 1, 2: 2, 3: 3}, "p", acked=[spans, post],
                          side_acked=[old, probe])
        m = mod._stall_metrics(wl, t0, t1, 250.0, exclude_node=1)
        self.assertEqual(m["writes_acked_during_stall"], 0)
        self.assertEqual(m["probe_writes_acked_during_stall"], 1)
        self.assertEqual(m["writes_in_stall_window"], 1, "probes must not enter the writer series")
        self.assertEqual(m["max_ms"], 2600.0)
        with self.assertRaises(mod.GateError):
            mod.verify_stall_progress("process-stall", m)  # never for follower stalls
        mod.verify_stall_progress("leader-stall", m, majority_probes=True)
        wl_none = mod.Workload({1: 1, 2: 2, 3: 3}, "p", acked=[spans, post], side_acked=[old])
        m_none = mod._stall_metrics(wl_none, t0, t1, 250.0, exclude_node=1)
        with self.assertRaises(mod.GateError):
            mod.verify_stall_progress("leader-stall", m_none, majority_probes=True)

    def test_scenario_passes_with_writer_blocked_on_old_leader_through_sigcont(self) -> None:
        fc = StallFakeCluster(elect_after=0.4)
        try:
            with tempfile.TemporaryDirectory() as d:
                c = mod.Cluster(pathlib.Path("/bin/true"), pathlib.Path(d))
                for i, v in fc.voters.items():
                    c.voters[i].client_port = v.port
                c.wait_leader = lambda among, timeout=20.0, exclude=None: fc.leader  # type: ignore
                c.agreed_leader = fc.agreed_leader  # type: ignore[method-assign]
                c.sigstop = fc.sigstop  # type: ignore[method-assign]
                c.sigcont = fc.sigcont  # type: ignore[method-assign]
                c.status = lambda i, timeout=2.0: {"role": "follower"}  # type: ignore
                c.wait_converged = lambda *a, **k: 0.0  # type: ignore
                # raft_tick_ms=25: derived budget = 2 * 0.5 + 1 = 2.0 s = the window.
                args = mod.parse_args(["--bin-dir", d, "--stall-seconds", "2",
                                       "--raft-tick-ms", "25",
                                       "--warmup-seconds", "0.3", "--settle-seconds", "0.1"])
                ctx = mod.Ctx(c, args)
                m = mod.scenario_leader_stall(ctx)
                wl = ctx.workloads[-1]
        finally:
            fc.resumed.set()
            fc.close()
        self.assertEqual([e[0] for e in fc.events], ["stop", "cont"])
        self.assertEqual(m["writes_acked_during_stall"], 0,
                         "the sequential writer must have been blocked on the old leader")
        self.assertGreaterEqual(m["probe_writes_acked_during_stall"], 1)
        self.assertIsNotNone(m["election_seconds"])
        self.assertLessEqual(m["election_seconds"], 2.0)
        self.assertIsNotNone(m["first_majority_ack_seconds"])
        self.assertLessEqual(m["first_majority_ack_seconds"], 2.0)
        self.assertEqual(m["leader_after"], 2)
        self.assertEqual(m["leader_stall_budget_seconds"], 2.0)
        self.assertEqual(m["leader_stall_window_seconds"], 2.0)
        self.assertEqual(m["scheduled_stall_seconds"], 2.0)
        self.assertEqual(m["raft_tick_ms"], 25)
        # The writer's latency series is its own: the write that sat on the stopped
        # leader through SIGCONT is in it, the probe acks are not.
        self.assertGreaterEqual(m["max_ms"], 1900.0)
        probe_keys = {r.key for r in wl.side_snapshot()}
        self.assertTrue(probe_keys and all("stall-probe" in k for k in probe_keys))
        self.assertFalse(probe_keys & {r.key for r in wl.snapshot()})


class TestLeaseCandidateRotation(unittest.TestCase):
    """R3 P1-3: an unknown PUT outcome on a dead voter ends THAT attempt only; the next
    independent attempts start past it and land on live voters."""

    def test_four_attempts_with_voter_one_dead_rotate_onto_live_voters(self) -> None:
        store = FakeLeaseStore()
        first: list[int] = []
        contacted: list[int] = []
        attempt = [0]

        def call(port: int, method: str, path: str, body: bytes = b"",
                 timeout: float = 1.0) -> object:
            contacted.append(port)
            if len(first) < attempt[0]:
                first.append(port)
            if port == 11:
                return None  # dead voter 1: transport error (unknown outcome)
            if method == "PUT" and port == 13:
                return 503, {"error": "not the raft leader", "leader": 2}
            return store.call(port, method, path, body, timeout)

        e = mod.LeaseElector("kube-scheduler", "x", {1: 11, 2: 12, 3: 13}, lease_duration=4,
                             renew_deadline=3, retry_period=0.5, call=call)
        results = []
        for i in range(4):
            attempt[0] += 1
            results.append(e._send("PUT", f"/kv/k{i}?if_mod_rev=0", b"{}"))
        self.assertIsNone(results[0])
        self.assertEqual(first[0], 11)
        self.assertEqual(contacted.count(11), 1, "the dead voter was retried")
        self.assertEqual(first[1:], [12, 12, 12])
        self.assertEqual([r[0] if r else None for r in results[1:]], [200, 200, 200])

    def test_all_unknown_attempts_round_robin_over_every_voter(self) -> None:
        firsts: list[int] = []

        def none(port: int, method: str, path: str, body: bytes = b"",
                 timeout: float = 1.0) -> object:
            firsts.append(port)
            return None

        e = mod.LeaseElector("kube-scheduler", "x", {1: 11, 2: 12, 3: 13}, lease_duration=4,
                             renew_deadline=3, retry_period=0.5, call=none)
        for _ in range(4):
            self.assertIsNone(e._send("PUT", "/kv/k?if_mod_rev=7", b"{}"))
        self.assertEqual(firsts, [11, 12, 13, 11], "one PUT per attempt, rotating")

    def test_elector_acquires_with_voter_one_dead(self) -> None:
        store = FakeLeaseStore()

        def call(port: int, method: str, path: str, body: bytes = b"",
                 timeout: float = 1.0) -> object:
            if port == 11:
                return None
            if method == "PUT" and port == 13:
                return 503, {"error": "not the raft leader", "leader": 2}
            return store.call(port, method, path, body, timeout)

        e = mod.LeaseElector("kube-scheduler", "x", {1: 11, 2: 12, 3: 13}, lease_duration=4,
                             renew_deadline=3, retry_period=0.5, call=call,
                             clock=FakeClock())
        for _ in range(4):
            e.step()
        self.assertTrue(e.leading, "the candidate stayed pinned to the dead voter")


class TestRequiredWindowP95(unittest.TestCase):
    """R3 P1-4: a longer stall can never dilute a failing first-two-second p95."""

    def test_slow_first_two_seconds_fail_despite_fast_seconds_two_to_four(self) -> None:
        t0 = 1000.0
        recs = [mod.WriteRecord("k0", "v", 1, 1, t0, 1800.0, 1),
                mod.WriteRecord("k1", "v", 2, 1, t0 + 1.8, 1800.0, 1)]
        for k in range(1, 201):
            recs.append(mod.WriteRecord(f"f{k}", "v", 2 + k, 1, t0 + 2.0 + 0.0099 * k, 9.0, 1))
        recs.append(mod.WriteRecord("after", "v", 999, 1, t0 + 4.1, 9.0, 1))
        wl = mod.Workload({1: 1}, "chaos/disk-stall-follower", acked=recs, probe_every=0)
        m = mod._stall_metrics(wl, t0, t0 + 4.0, 250.0)
        self.assertLessEqual(m["p95_ms"], 250.0, "the full-window p95 is diluted")
        self.assertEqual(m["required_window_seconds"], mod.GATE_MIN_STALL_SECONDS)
        self.assertEqual(m["p95_required_window_ms"], 1800.0)
        with self.assertRaises(mod.GateError) as cm:
            mod.verify_stall_p95("disk-stall-follower", m, 250.0, 4.0, "follower")
        self.assertIn("required first", str(cm.exception))

    def test_fast_required_window_passes(self) -> None:
        t0 = 1000.0
        recs = [mod.WriteRecord(f"f{k}", "v", k + 1, 1, t0 + 0.02 * k, 9.0, 1)
                for k in range(200)]
        recs.append(mod.WriteRecord("after", "v", 999, 1, t0 + 4.1, 9.0, 1))
        wl = mod.Workload({1: 1}, "p", acked=recs, probe_every=0)
        m = mod._stall_metrics(wl, t0, t0 + 4.0, 250.0)
        mod.verify_stall_p95("x", m, 250.0, 4.0, "follower")
        empty = dict(m, writes_in_required_window=0, p95_required_window_ms=0.0)
        with self.assertRaises(mod.GateError):
            mod.verify_stall_p95("x", empty, 250.0, 4.0, "follower")


class TestFinalCatchup(unittest.TestCase):
    """R3 P1-5: ordinary Raft catch-up is waited for (bounded) across `chaos/` AND
    `leases/` before the voters are declared diverged."""

    OBS = staticmethod(lambda: _observer([(1, {"role": "leader", "term": 3})]))

    @staticmethod
    def _items(lease_value: dict) -> dict:
        return {i: {"chaos/": {"chaos/x/w-000000": "v0"},
                    "leases/": {"leases/kube-system/kube-scheduler": lease_value[i]}}
                for i in mod.VOTER_IDS}

    def _ctx(self, statuses: object, items: object) -> "mod.Ctx":
        ctx = mod.Ctx(_StubGlobalCluster(statuses, items), mod.parse_args(["--bin-dir", "/x"]))
        ctx.acked_total["chaos/x/w-000000"] = "v0"
        ctx.lease_proof["leases"] = {"kube-scheduler": {}}
        return ctx

    def test_42_42_41_converges_to_42_on_the_next_poll(self) -> None:
        same = self._items({1: "L2", 2: "L2", 3: "L2"})
        polls = [{1: {"revision": 42}, 2: {"revision": 42}, 3: {"revision": 41}},
                 {1: {"revision": 42}, 2: {"revision": 42}, 3: {"revision": 42}}]
        ctx = self._ctx(polls, same)
        out = mod.verify_global(ctx, self.OBS(), timeout=5.0, poll=0.01)
        self.assertEqual(out["final_revisions"], {1: 42, 2: 42, 3: 42})
        self.assertGreaterEqual(ctx.cluster.polls, 2)

    def test_lagging_lease_view_catches_up(self) -> None:
        polls = [{i: {"revision": 42} for i in mod.VOTER_IDS}]
        items = [self._items({1: "L2", 2: "L2", 3: "L1"}), self._items({1: "L2", 2: "L2", 3: "L2"})]
        mod.verify_global(self._ctx(polls, items), self.OBS(), timeout=5.0, poll=0.01)

    def test_persistent_divergence_fails_after_the_bound(self) -> None:
        stuck = [{1: {"revision": 42}, 2: {"revision": 42}, 3: {"revision": 41}}]
        same = self._items({1: "L2", 2: "L2", 3: "L2"})
        t = time.monotonic()
        with self.assertRaises(mod.GateError) as cm:
            mod.verify_global(self._ctx(stuck, same), self.OBS(), timeout=0.3, poll=0.01)
        self.assertIn("disagree on the revision", str(cm.exception))
        self.assertGreaterEqual(time.monotonic() - t, 0.3)
        good = [{i: {"revision": 42} for i in mod.VOTER_IDS}]
        for items in (self._items({1: "L2", 2: "L2", 3: "L1"}),
                      {i: {"chaos/": {"chaos/x/w-000000": "v0"}, "leases/": {}}
                       for i in mod.VOTER_IDS}):
            with self.assertRaises(mod.GateError) as cm:
                mod.verify_global(self._ctx(good, items), self.OBS(), timeout=0.2, poll=0.01)
            self.assertIn("leases/", str(cm.exception))


_RUN_SH = TOOLS_DIR / "run.sh"
_STALE_PASS = '{"verdict": "gate-pass", "passed": true, "counts_for_gate": true}\n'


class TestProvisionalInvalidation(unittest.TestCase):
    """R3 P1-6: a stale gate-pass never survives a failed build or a failed (ENOSPC)
    provisional write -- in `run.sh` before the build, and in the Python harness."""

    def _run_sh(self, d: pathlib.Path, fakes: dict) -> subprocess.CompletedProcess:
        fb = d / "fakebin"
        fb.mkdir()
        for name, body in fakes.items():
            f = fb / name
            f.write_text("#!/bin/sh\n" + body)
            f.chmod(0o755)
        env = {k: v for k, v in os.environ.items() if k != "RK_HA_CHAOS_BIN_DIR"}
        env["PATH"] = f"{fb}:{env.get('PATH', '/usr/bin:/bin')}"
        return subprocess.run(["bash", str(_RUN_SH), "--report-out", str(d / "out" / "r.json")],
                              capture_output=True, timeout=60, check=False, env=env)

    def test_run_sh_build_failure_replaces_stale_gate_pass(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            d = pathlib.Path(td)
            (d / "out").mkdir()
            (d / "out" / "r.json").write_text(_STALE_PASS)
            res = self._run_sh(d, {"cargo": f"touch '{d}/cargo-ran'; exit 101\n"})
            self.assertEqual(res.returncode, 1, res.stderr)
            self.assertTrue((d / "cargo-ran").exists())
            rep = json.loads((d / "out" / "r.json").read_text())
            self.assertEqual(rep["verdict"], "fail")
            self.assertIs(rep["passed"], False)
            self.assertIs(rep["counts_for_gate"], False)
            self.assertEqual(rep["status"], "build-failed")
            self.assertEqual(sorted(p.name for p in (d / "out").iterdir()), ["r.json"])

    def test_run_sh_provisional_enospc_removes_stale_gate_pass_before_build(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            d = pathlib.Path(td)
            (d / "out").mkdir()
            (d / "out" / "r.json").write_text(_STALE_PASS)
            res = self._run_sh(d, {
                "cargo": f"touch '{d}/cargo-ran'; exit 0\n",
                "mv": "echo 'mv: No space left on device' >&2; exit 1\n"})
            self.assertEqual(res.returncode, 1)
            self.assertFalse((d / "cargo-ran").exists(), "the build ran after a failed write")
            self.assertEqual(list((d / "out").iterdir()), [], "stale gate-pass survived")
            self.assertIn(b"stale report removed", res.stderr)

    def test_python_provisional_enospc_removes_stale_gate_pass(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            out = pathlib.Path(td) / "r.json"
            out.write_text(_STALE_PASS)
            err = OSError(errno.ENOSPC, "No space left on device")
            with mock.patch.object(mod, "publish_report", side_effect=err), \
                    mock.patch("sys.stderr", new_callable=io.StringIO) as se, \
                    mock.patch.object(mod, "run_gate") as run_gate:
                rc = mod.main(["--bin-dir", td, "--report-out", str(out)])
            self.assertEqual(rc, 1)
            run_gate.assert_not_called()
            self.assertFalse(out.exists(), "stale gate-pass survived a failed provisional write")
            self.assertIn("stale report removed", se.getvalue())


class TestFinalPublication(unittest.TestCase):
    """R3 P1-7 / P1-8: file verdict, stdout and exit code always agree -- a failed final
    publication prints FAIL; a signal at / after the single commit point is absorbed."""

    def _run(self, mode: str) -> tuple:
        with tempfile.TemporaryDirectory() as d:
            res = subprocess.run([sys.executable, "-c", _MAIN_DRIVER, str(TOOLS_DIR), mode, d],
                                 capture_output=True, timeout=60, check=False)
            path = pathlib.Path(d) / "report.json"
            rep = json.loads(path.read_text()) if path.exists() else None
            leftovers = [p.name for p in pathlib.Path(d).iterdir() if p.name.endswith(".tmp")]
            self.assertEqual(leftovers, [])
            return res.returncode, rep, res.stdout.decode(), res.stderr.decode()

    @staticmethod
    def _stdout_report(out: str) -> dict:
        start = out.index("{\n")
        end = out.index("\n}\n", start) + 2
        return json.loads(out[start:end])

    def test_control_gate_pass_agrees_everywhere(self) -> None:
        rc, rep, out, _ = self._run("none")
        self.assertEqual((rc, rep["verdict"], rep["exit_code"]), (0, "diagnostic-pass", 0))
        self.assertEqual(self._stdout_report(out), rep)

    def test_enospc_on_final_publication_prints_fail(self) -> None:
        rc, rep, out, err = self._run("enospc-final")
        self.assertEqual(rc, 1)
        self.assertIsNone(rep, "no report may remain after a failed final publication")
        printed = self._stdout_report(out)
        self.assertEqual(printed["verdict"], "fail")
        self.assertIs(printed["passed"], False)
        self.assertIs(printed["counts_for_gate"], False)
        self.assertIs(printed["report_published"], False)
        self.assertEqual(printed["exit_code"], 1)
        self.assertIn("could not publish", printed["error"])
        self.assertNotIn("gate-pass", out)
        self.assertNotIn("[test-ha-chaos] PASS", out)
        self.assertIn("[test-ha-chaos] FAIL", out)

    def test_sigterm_during_stdout_is_absorbed_after_commit(self) -> None:
        rc, rep, out, err = self._run("stdout")
        self.assertEqual(rep["verdict"], "gate-pass")
        self.assertEqual(rc, rep["exit_code"])
        self.assertEqual(rc, 0)
        self.assertEqual(self._stdout_report(out), rep, "stdout disagrees with the file")
        self.assertIn("[test-ha-chaos] PASS\n", out)
        self.assertIn("SIGTERM received after the verdict was committed", err)

    def test_sigterm_inside_the_commit_rename_is_absorbed(self) -> None:
        rc, rep, out, err = self._run("commit")
        self.assertEqual((rc, rep["verdict"], rep["exit_code"]), (0, "gate-pass", 0))
        self.assertEqual(self._stdout_report(out), rep)
        self.assertIn("absorbed", err)

    def test_sigterm_before_the_commit_point_fails_everywhere(self) -> None:
        rc, rep, out, _ = self._run("publish")
        term = int(signal.SIGTERM)
        self.assertEqual((rc, rep["exit_code"], rep["verdict"]), (128 + term, 128 + term, "fail"))
        self.assertEqual(self._stdout_report(out), rep)
        self.assertNotIn("[test-ha-chaos] PASS", out)

    def test_broken_stdout_pipe_keeps_the_committed_exit_code(self) -> None:
        rc, rep, out, err = self._run("epipe")
        self.assertEqual((rc, rep["verdict"], rep["exit_code"]), (0, "gate-pass", 0))
        self.assertNotIn("Traceback", err)

    def test_eio_on_final_directory_fsync_withdraws_the_pass(self) -> None:
        """Astra R4 P1 (Rule 5): `EIO` on the directory fsync AFTER the rename is a
        failed publication -- the PASS is withdrawn and the run exits non-zero."""
        rc, rep, out, err = self._run("eio-dirsync")
        self.assertEqual(rc, 1)
        self.assertIsNone(rep, "a report whose rename is not durable must be withdrawn")
        printed = self._stdout_report(out)
        self.assertEqual((printed["verdict"], printed["exit_code"]), ("fail", 1))
        self.assertIs(printed["passed"], False)
        self.assertIs(printed["report_published"], False)
        self.assertIn("could not publish", printed["error"])
        self.assertIn("Input/output error", printed["error"])
        self.assertNotIn("gate-pass", out)
        self.assertIn("[test-ha-chaos] FAIL", out)
        self.assertNotIn("[test-ha-chaos] PASS", out)

    @unittest.skipUnless(os.path.exists("/dev/full"), "needs /dev/full")
    def test_dev_full_stdout_after_commit_keeps_the_committed_exit_code(self) -> None:
        """Astra R4 P1 (Rule 5): stdout redirected to /dev/full right after the commit
        (`ENOSPC` on every flush) must not turn the committed exit 0 into 120."""
        rc, rep, out, err = self._run("devfull")
        self.assertEqual((rep["verdict"], rep["exit_code"]), ("gate-pass", 0))
        self.assertEqual(rc, 0, f"exit status contradicts the committed report: {err}")
        self.assertNotIn("Traceback", err)
        self.assertNotIn("Exception ignored", err)


if __name__ == "__main__":
    unittest.main()
