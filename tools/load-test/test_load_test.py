#!/usr/bin/env python3
"""Unit tests for the load-test statistics (stdlib unittest, no server)."""
from __future__ import annotations

import importlib.util
import hashlib
import pathlib
import unittest
import contextlib
import io
import json
import tempfile
from types import SimpleNamespace
from unittest import mock

HERE = pathlib.Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location("load_test", HERE / "load_test.py")
assert _spec is not None and _spec.loader is not None
lt = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(lt)


class PercentileTests(unittest.TestCase):
    def test_nearest_rank(self) -> None:
        values = [float(i) for i in range(1, 101)]
        self.assertEqual(lt.percentile(values, 0.50), 50.0)
        self.assertEqual(lt.percentile(values, 0.95), 95.0)
        self.assertEqual(lt.percentile(values, 0.99), 99.0)
        self.assertEqual(lt.percentile(values, 1.0), 100.0)

    def test_empty(self) -> None:
        self.assertEqual(lt.percentile([], 0.99), 0.0)
        self.assertEqual(lt.latency_summary([])["count"], 0)

    def test_summary_is_milliseconds(self) -> None:
        s = lt.latency_summary([0.001, 0.002, 0.003])
        self.assertEqual(s["count"], 3)
        self.assertAlmostEqual(s["p50"], 2.0, places=3)
        self.assertAlmostEqual(s["max"], 3.0, places=3)


class SamplesTests(unittest.TestCase):
    def test_errors_and_status_codes(self) -> None:
        s = lt.Samples()
        s.record("create", 0.01, 201)
        s.record("create", 0.02, 500)
        s.record("get", 0.0, None)
        snap = s.snapshot()
        self.assertEqual(snap["ops"], 3)
        self.assertEqual(snap["errors"], 2)
        self.assertAlmostEqual(snap["error_rate"], 2 / 3, places=6)
        self.assertEqual(snap["status_codes"], {"201": 1, "500": 1})
        self.assertEqual(snap["per_verb"]["create"]["count"], 2)
        self.assertEqual(snap["per_verb"]["get"]["count"], 1)


class HarnessTests(unittest.TestCase):
    def test_transport_latency_includes_reconnect_and_does_not_replay_writes(self) -> None:
        client = lt.Client("localhost", 1, mock.Mock())
        connection = mock.Mock()
        connection.request.side_effect = [TimeoutError(), None, TimeoutError()]
        connection.getresponse.return_value = SimpleNamespace(status=200, read=lambda: b"ok")
        with mock.patch.object(lt.http.client, "HTTPSConnection", return_value=connection), \
             mock.patch.object(lt.time, "perf_counter", side_effect=[1, 6, 7]):
            self.assertEqual(client.request("GET", "/"), (200, b"ok", 5))
            with self.assertRaises(TimeoutError):
                client.request("POST", "/", "{}")
            self.assertEqual(connection.request.call_count, 3)

    def test_worker_failure_cannot_pass_on_partial_data(self) -> None:
        def failed(i, host, port, ctx, stop, samples, list_every):
            samples.record("create", 0.001, 201)
            raise ValueError("malformed response")

        args = SimpleNamespace(concurrency=1, duration=60, list_every=1)
        with mock.patch.object(lt, "worker", failed):
            snap, errors = lt.run_workers(args, 443, mock.Mock())
        self.assertEqual(snap["ops"], 1)
        self.assertIn("malformed response", errors[0])

    def test_failed_requests_keep_their_elapsed_time(self) -> None:
        stop = lt.threading.Event()
        samples = lt.Samples()

        def timeout(*args):
            stop.set()
            raise TimeoutError()

        with mock.patch.object(lt.Client, "request", timeout), \
             mock.patch.object(lt.time, "perf_counter", side_effect=range(8)):
            lt.worker(0, "localhost", 443, mock.Mock(), stop, samples, 1)
        snap = samples.snapshot()
        self.assertEqual(snap["errors"], 4)
        self.assertEqual(snap["per_verb"]["get"]["p99"], 1000)
        self.assertEqual(snap["per_verb"]["create"]["errors"], 1)

    def test_metrics_require_all_verbs_on_the_measured_resource(self) -> None:
        rows = ['kubernetes_build_info{git_version="v1.37.3"} 1',
                'process_cpu_seconds_total 0.5', 'process_resident_memory_bytes 10000']
        rows.extend('apiserver_request_sli_duration_seconds_count{resource="configmaps",verb="'
                    + verb + '",version="v1"} 3' for verb in ("GET", "LIST", "POST", "PUT", "DELETE"))
        raw = "\n".join(rows).encode()
        self.assertTrue(lt.metrics_evidence(raw)["ok"])
        for invalid in (raw.replace(b'GET', b'WATCH'), raw.replace(b'configmaps', b'pods'),
                        raw.replace(b'} 3', b'} NaN'), raw.replace(b'} 3', b'} 0'), b'# TYPE kubernetes_build_info gauge'):
            self.assertFalse(lt.metrics_evidence(invalid)["ok"])
        with mock.patch.object(lt.sys, "platform", "linux"):
            self.assertFalse(lt.metrics_evidence(raw.replace(b'process_cpu_seconds_total', b'unknown'))["ok"])

    def test_invalid_arguments_are_rejected_before_startup(self) -> None:
        for option, value in [("--duration", "inf"), ("--max-p99-ms", "-1"),
                              ("--concurrency", "0"), ("--list-every", "0"), ("--max-error-rate", "nan")]:
            with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as cm:
                lt.main([option, value])
            self.assertEqual(cm.exception.code, 2)

    def test_prebuilt_control_and_forge_metadata(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            binary = pathlib.Path(d) / "rustkube"
            binary.write_bytes(b"known binary")
            digest = hashlib.sha256(binary.read_bytes()).hexdigest()
            self.assertEqual(lt.identify_build(binary), {"sha256": digest})
            manifest = binary.with_name("rustkube.build.json")
            meta = {"sha256": digest, "policy": "mixed", "revision": "abc", "tool": "forge"}
            manifest.write_text(json.dumps({**meta, "run_dir": "/private/build/dir"}))
            self.assertEqual(lt.identify_build(binary), meta)
            binary.write_bytes(b"different binary")
            with self.assertRaisesRegex(lt.GateError, "does not match"):
                lt.identify_build(binary)
            for invalid in ("{", "null", "{}"):
                manifest.write_text(invalid)
                with self.assertRaises(lt.GateError):
                    lt.identify_build(binary)

    def test_missing_binary_produces_report_and_cargo_layout_works(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            path = pathlib.Path(d)
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(lt.main(["--bin-dir", d, "--report-out", str(path / "result.json")]), 1)
            self.assertFalse(json.loads((path / "result.json").read_text())["ok"])
            for name in ("rustkube-server-single", "rustkube"):
                (path / name).touch(mode=0o755)
                self.assertEqual(lt.resolve_server_binary(d), path / name)


if __name__ == "__main__":
    unittest.main()
