#!/usr/bin/env python3
"""Offline unit tests for tools/ha-chaos/test_ha_chaos.py (safe under -O / -OO)."""

from __future__ import annotations

import http.server
import json
import os
import pathlib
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
        obs = mod.LeaderObserver.__new__(mod.LeaderObserver)
        obs.leaders_by_term = {}
        obs.samples = 0
        obs.record(1, {"role": "leader", "term": 3})
        obs.record(2, {"role": "leader", "term": 4})
        obs.record(3, {"role": "follower", "term": 4})
        self.assertEqual(obs.dual_leaders(), {})
        obs.record(3, {"role": "leader", "term": 4})
        self.assertEqual(obs.dual_leaders(), {4: [2, 3]})
        self.assertEqual(obs.samples, 4)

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
            with self.assertRaises(mod.GateError):
                mod.run_gate(args)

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


if __name__ == "__main__":
    unittest.main()
