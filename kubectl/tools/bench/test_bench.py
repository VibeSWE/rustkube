#!/usr/bin/env python3
"""Unit tests for kubectl/tools/bench/bench.py (stdlib unittest only)."""

from __future__ import annotations

import contextlib
import copy
import io
import json
import os
import re
import sys
import tempfile
import unittest
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import bench  # noqa: E402


STUB_TEMPLATE = """#!/usr/bin/env python3
import json
import os
import sys
import urllib.request

UNSUPPORTED = {unsupported!r}
CHEAT = {cheat!r}


def fail(message, code=2):
    sys.stderr.write(message + "\\n")
    sys.exit(code)


args = sys.argv[1:]
kubeconfig = None
cache_dir = None
rest = []
index = 0
while index < len(args):
    arg = args[index]
    if arg == "--kubeconfig" and index + 1 < len(args):
        kubeconfig = args[index + 1]
        index += 2
        continue
    if arg == "--cache-dir" and index + 1 < len(args):
        cache_dir = args[index + 1]
        index += 2
        continue
    rest.append(arg)
    index += 1

is_get = bool(rest) and rest[0] == "get"
if not is_get and os.environ.get("KUBECONFIG") != "/dev/null":
    fail("stub: KUBECONFIG must be /dev/null", 97)

if rest[:2] == ["version", "--client"]:
    print("Client Version: v0.0.0-stub")
    print("Kustomize Version: v5.0.0-stub")
    sys.exit(0)
if rest == ["--help"]:
    print("stub kubectl help")
    sys.exit(0)
if rest[:2] == ["__complete", "get"]:
    if UNSUPPORTED:
        sys.stderr.write("error: unknown or unimplemented command `__complete`\\n")
        sys.exit(1)
    print("get\\tDisplay one or many resources")
    print(":4")
    sys.exit(0)
if len(rest) == 2 and rest[0] == "kustomize":
    if UNSUPPORTED:
        sys.stderr.write("error: unknown or unimplemented command `kustomize`\\n")
        sys.exit(1)
    if not os.path.isdir(rest[1]):
        sys.stderr.write("stub: kustomize dir missing\\n")
        sys.exit(3)
    print("apiVersion: v1")
    print("kind: List")
    sys.exit(0)

if is_get and rest[1:2] == ["pods"]:
    if not kubeconfig or not os.path.isfile(kubeconfig):
        fail("stub: missing --kubeconfig", 94)
    if not cache_dir or not os.path.isdir(cache_dir):
        fail("stub: missing --cache-dir", 95)
    server = None
    with open(kubeconfig, "r", encoding="utf-8") as handle:
        for line in handle:
            stripped = line.strip()
            if stripped.startswith("server:"):
                server = stripped.split(":", 1)[1].strip()
                break
    if not server:
        fail("stub: kubeconfig missing server", 96)
    output_format = ""
    if "-o" in rest:
        pos = rest.index("-o")
        if pos + 1 < len(rest):
            output_format = rest[pos + 1]
    elif "--output" in rest:
        pos = rest.index("--output")
        if pos + 1 < len(rest):
            output_format = rest[pos + 1]
    if not output_format:
        fail("stub: missing -o output format", 98)
    if output_format == "wide":
        request = urllib.request.Request(
            server + "/api/v1/pods",
            headers={{"Accept": "application/json;as=Table;v=v1;g=meta.k8s.io,application/json"}},
        )
        with urllib.request.urlopen(request, timeout=10) as response:
            payload = json.loads(response.read().decode("utf-8"))
        if payload.get("kind") != "Table":
            fail("stub: expected Table response", 99)
        if CHEAT:
            print("NAMESPACE NAME")
            sys.exit(0)
        print("NAMESPACE   NAME   READY   STATUS   RESTARTS   AGE   IP   NODE   NOMINATED NODE   READINESS GATES")
        for row in payload.get("rows", []):
            cells = row.get("cells", [])
            namespace = ((row.get("object") or {{}}).get("metadata") or {{}}).get("namespace", "")
            print(str(namespace) + "\\t" + "\\t".join(str(cell) for cell in cells))
        sys.exit(0)
    if output_format.startswith("jsonpath="):
        request = urllib.request.Request(
            server + "/api/v1/pods",
            headers={{"Accept": "application/json"}},
        )
        with urllib.request.urlopen(request, timeout=10) as response:
            payload = json.loads(response.read().decode("utf-8"))
        if payload.get("kind") != "PodList":
            fail("stub: expected PodList response", 99)
        if CHEAT:
            print("cheated")
            sys.exit(0)
        for item in payload.get("items", []):
            metadata = item.get("metadata") or {{}}
            status = item.get("status") or {{}}
            print(str(metadata.get("name", "")) + "\\t" + str(status.get("phase", "")))
        sys.exit(0)
    fail("stub: unsupported -o format " + output_format, 92)

sys.stderr.write("stub: unknown command: " + " ".join(args) + "\\n")
sys.exit(2)
"""


def write_stub(
    directory: Path,
    name: str = "stub-kctl",
    unsupported: bool = False,
    cheat: bool = False,
) -> Path:
    path = directory / name
    path.write_text(
        STUB_TEMPLATE.format(unsupported=unsupported, cheat=cheat),
        encoding="utf-8",
    )
    path.chmod(0o755)
    return path


def make_report(
    *,
    bin_path: str,
    version: str,
    size_bytes: int,
    benchmarks: dict,
) -> dict:
    return {
        "schema_version": 1,
        "timestamp_utc": "2026-01-01T00:00:00Z",
        "host": "test-host",
        "binary": {
            "bin_path": bin_path,
            "resolved_realpath": bin_path,
            "binary_size_bytes": size_bytes,
            "version_stdout": version,
        },
        "benchmarks": benchmarks,
    }


def supported_rec(p50: float, rss: int, iterations: int = 5) -> dict:
    return {
        "supported": True,
        "command": ["stub", "work"],
        "iterations": iterations,
        "exit_code": 0,
        "min_ms": p50 / 2.0,
        "p50_ms": p50,
        "p95_ms": p50 * 1.2,
        "peak_rss_kib": rss,
    }


def unsupported_rec(error: str = "unimplemented") -> dict:
    return {
        "supported": False,
        "command": ["stub", "work"],
        "iterations": 0,
        "exit_code": 1,
        "min_ms": None,
        "p50_ms": None,
        "p95_ms": None,
        "peak_rss_kib": None,
        "error": error,
    }


def recursive_keys(value):
    if isinstance(value, dict):
        return {k: recursive_keys(v) for k, v in value.items()}
    if isinstance(value, list):
        return [recursive_keys(v) for v in value]
    return type(value).__name__


class TestPercentile(unittest.TestCase):
    def test_median_odd_and_even(self):
        self.assertEqual(bench.percentile([3, 1, 2], 50), 2.0)
        self.assertEqual(bench.percentile([1, 2, 3, 4], 50), 2.5)

    def test_linear_interpolation(self):
        self.assertAlmostEqual(bench.percentile(range(1, 11), 95), 9.55)
        self.assertAlmostEqual(bench.percentile([10, 20], 25), 12.5)
        self.assertAlmostEqual(bench.percentile([10, 20], 75), 17.5)

    def test_bounds_and_single_value(self):
        values = [5, 1, 9]
        self.assertEqual(bench.percentile(values, 0), 1.0)
        self.assertEqual(bench.percentile(values, 100), 9.0)
        self.assertEqual(bench.percentile([42], 95), 42.0)
        # Input sequence must not be mutated.
        self.assertEqual(values, [5, 1, 9])

    def test_invalid_inputs(self):
        with self.assertRaises(ValueError):
            bench.percentile([], 50)
        with self.assertRaises(ValueError):
            bench.percentile([1], -1)
        with self.assertRaises(ValueError):
            bench.percentile([1], 101)


class TestSyntheticFixture(unittest.TestCase):
    def test_fixture_is_standalone_multi_overlay(self):
        with tempfile.TemporaryDirectory() as tmp:
            prod = bench.create_synthetic_kustomize_fixture(Path(tmp))
            self.assertEqual(prod.name, "prod")
            self.assertTrue((prod / "kustomization.yaml").is_file())
            self.assertTrue((prod / "patch-deployment.yaml").is_file())
            self.assertTrue((Path(tmp) / "overlays" / "staging" / "kustomization.yaml").is_file())

            base = Path(tmp) / "base"
            base_kust = (base / "kustomization.yaml").read_text(encoding="utf-8")
            self.assertIn("configMapGenerator:", base_kust)
            self.assertIn("app-config", base_kust)
            item_files = list((base / "items").glob("item-*.yaml"))
            self.assertEqual(len(item_files), 24)
            resource_entries = [
                line for line in base_kust.splitlines() if line.strip().startswith("- items/")
            ]
            self.assertEqual(len(resource_entries), 24)
            # Namespace + Deployment + Service + 24 items = 27 base resources,
            # plus 2 generated ConfigMaps => 29 rendered resources (20+).
            self.assertGreaterEqual(len(resource_entries) + 3 + 2, 20)

            prod_kust = (prod / "kustomization.yaml").read_text(encoding="utf-8")
            self.assertIn("patches:", prod_kust)
            self.assertIn("behavior: merge", prod_kust)
            self.assertIn("../../base", prod_kust)


class TestRunCommand(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def run_bench_cli(self, *argv: str) -> tuple[int, str, str]:
        out = io.StringIO()
        err = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = bench.main(list(argv))
        return code, out.getvalue(), err.getvalue()

    def test_run_supported_stub_schema_and_metadata(self):
        stub = write_stub(self.tmp)
        report_path = self.tmp / "report.json"
        code, stdout, stderr = self.run_bench_cli(
            "run",
            "--bin",
            str(stub),
            "--out",
            str(report_path),
            "--iterations",
            "3",
            "--pod-count",
            "10",
        )
        self.assertEqual(code, 0, stderr)
        self.assertIn("6 supported, 0 unsupported", stdout)
        text = report_path.read_text(encoding="utf-8")
        self.assertTrue(text.endswith("\n"))
        # Deterministic serialization: sorted keys, 2-space indent, trailing newline.
        loaded = json.loads(text)
        self.assertEqual(text, json.dumps(loaded, indent=2, sort_keys=True) + "\n")

        self.assertEqual(loaded["schema_version"], 1)
        self.assertRegex(
            loaded["timestamp_utc"], r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$"
        )
        self.assertIsInstance(loaded["host"], str)
        self.assertTrue(loaded["host"])

        binary = loaded["binary"]
        self.assertEqual(
            set(binary),
            {"bin_path", "resolved_realpath", "binary_size_bytes", "version_stdout"},
        )
        self.assertEqual(binary["bin_path"], str(stub))
        self.assertEqual(binary["resolved_realpath"], os.path.realpath(stub))
        self.assertEqual(binary["binary_size_bytes"], os.path.getsize(stub))
        self.assertEqual(binary["version_stdout"], "Client Version: v0.0.0-stub\nKustomize Version: v5.0.0-stub")

        self.assertEqual(
            set(loaded["benchmarks"]),
            {
                "cold_version_client",
                "cold_help",
                "cold_complete",
                "kustomize_build",
                "list_10k_jsonpath",
                "list_10k_wide",
            },
        )
        for name, rec in loaded["benchmarks"].items():
            self.assertTrue(rec["supported"], name)
            self.assertEqual(rec["iterations"], 3, name)
            self.assertEqual(rec["exit_code"], 0, name)
            self.assertGreater(rec["min_ms"], 0, name)
            self.assertLessEqual(rec["min_ms"], rec["p50_ms"], name)
            self.assertLessEqual(rec["p50_ms"], rec["p95_ms"], name)
            self.assertGreater(rec["peak_rss_kib"], 0, name)
            self.assertIsInstance(rec["command"], list)
        self.assertEqual(
            loaded["benchmarks"]["kustomize_build"]["command"][-1],
            "<builtin-synthetic-fixture>",
        )
        jsonpath_cmd = loaded["benchmarks"]["list_10k_jsonpath"]["command"]
        self.assertIn("get", jsonpath_cmd)
        self.assertIn("pods", jsonpath_cmd)
        self.assertIn("-A", jsonpath_cmd)
        self.assertIn("--request-timeout=30s", jsonpath_cmd)
        self.assertTrue(any(arg.startswith("jsonpath={range") for arg in jsonpath_cmd))
        wide_cmd = loaded["benchmarks"]["list_10k_wide"]["command"]
        self.assertIn("wide", wide_cmd)
        self.assertIn("--request-timeout=30s", wide_cmd)

    def test_run_is_schema_deterministic_across_runs(self):
        stub = write_stub(self.tmp)
        report_a = self.tmp / "a.json"
        report_b = self.tmp / "b.json"
        code_a, _, err_a = self.run_bench_cli(
            "run",
            "--bin",
            str(stub),
            "--out",
            str(report_a),
            "--iterations",
            "2",
            "--pod-count",
            "10",
        )
        code_b, _, err_b = self.run_bench_cli(
            "run",
            "--bin",
            str(stub),
            "--out",
            str(report_b),
            "--iterations",
            "2",
            "--pod-count",
            "10",
        )
        self.assertEqual(code_a, 0, err_a)
        self.assertEqual(code_b, 0, err_b)
        doc_a = json.loads(report_a.read_text(encoding="utf-8"))
        doc_b = json.loads(report_b.read_text(encoding="utf-8"))
        self.assertEqual(recursive_keys(doc_a), recursive_keys(doc_b))
        self.assertEqual(doc_a["binary"], doc_b["binary"])
        self.assertEqual(set(doc_a["benchmarks"]), set(doc_b["benchmarks"]))
        for name in doc_a["benchmarks"]:
            self.assertEqual(
                set(doc_a["benchmarks"][name]), set(doc_b["benchmarks"][name])
            )
        self.assertEqual(bench.dumps_report(doc_a), bench.dumps_report(doc_a))

    def test_run_external_kustomize_dir(self):
        stub = write_stub(self.tmp)
        kdir = self.tmp / "kustomize-tree"
        kdir.mkdir()
        report_path = self.tmp / "external.json"
        code, _, stderr = self.run_bench_cli(
            "run",
            "--bin",
            str(stub),
            "--out",
            str(report_path),
            "--iterations",
            "1",
            "--pod-count",
            "10",
            "--kustomize-dir",
            str(kdir),
        )
        self.assertEqual(code, 0, stderr)
        report = json.loads(report_path.read_text(encoding="utf-8"))
        self.assertTrue(report["benchmarks"]["kustomize_build"]["supported"])
        self.assertEqual(
            report["benchmarks"]["kustomize_build"]["command"][-1],
            "<kustomize-dir>",
        )

    def test_run_list_iterations_override(self):
        stub = write_stub(self.tmp)
        report_path = self.tmp / "list.json"
        code, _, stderr = self.run_bench_cli(
            "run",
            "--bin",
            str(stub),
            "--out",
            str(report_path),
            "--iterations",
            "1",
            "--list-iterations",
            "2",
            "--pod-count",
            "10",
        )
        self.assertEqual(code, 0, stderr)
        report = json.loads(report_path.read_text(encoding="utf-8"))
        benches = report["benchmarks"]
        self.assertEqual(benches["cold_version_client"]["iterations"], 1)
        self.assertEqual(benches["list_10k_jsonpath"]["iterations"], 2)
        self.assertEqual(benches["list_10k_wide"]["iterations"], 2)

    def test_run_rejects_stdout_line_count_mismatch(self):
        stub = write_stub(self.tmp, name="cheat-kctl", cheat=True)
        report_path = self.tmp / "cheat.json"
        code, _, stderr = self.run_bench_cli(
            "run",
            "--bin",
            str(stub),
            "--out",
            str(report_path),
            "--iterations",
            "1",
            "--pod-count",
            "10",
        )
        self.assertEqual(code, 2)
        self.assertIn("stdout lines", stderr)
        self.assertIn("expected 10", stderr)
        self.assertFalse(report_path.exists())

    def test_validate_stdout_line_counts(self):
        jsonpath_workload = bench.Workload(
            name="list_10k_jsonpath",
            argv=(),
            display_argv=(),
            expected_stdout_lines=10_000,
        )
        wide_workload = bench.Workload(
            name="list_10k_wide",
            argv=(),
            display_argv=(),
            expected_stdout_lines=10_001,
        )
        bench._validate_stdout_lines(
            jsonpath_workload,
            bench.ChildResult(0, 1.0, 1, "line\n" * 10_000, ""),
        )
        bench._validate_stdout_lines(
            wide_workload,
            bench.ChildResult(0, 1.0, 1, "header\n" + "row\n" * 10_000, ""),
        )
        with self.assertRaises(bench.BenchError) as ctx:
            bench._validate_stdout_lines(
                jsonpath_workload,
                bench.ChildResult(0, 1.0, 1, "line\n" * 9_999, ""),
            )
        self.assertIn("9999 stdout lines", str(ctx.exception))
        self.assertIn("expected 10000", str(ctx.exception))
        with self.assertRaises(bench.BenchError):
            bench._validate_stdout_lines(
                wide_workload,
                bench.ChildResult(0, 1.0, 1, "header\n" + "row\n" * 9_999, ""),
            )

    def test_run_unsupported_subcommands_recorded_cleanly(self):
        stub = write_stub(self.tmp, name="unsupported-kctl", unsupported=True)
        report_path = self.tmp / "unsupported.json"
        code, stdout, stderr = self.run_bench_cli(
            "run",
            "--bin",
            str(stub),
            "--out",
            str(report_path),
            "--iterations",
            "3",
            "--pod-count",
            "10",
        )
        self.assertEqual(code, 0, stderr)
        self.assertIn("4 supported, 2 unsupported", stdout)
        report = json.loads(report_path.read_text(encoding="utf-8"))
        self.assertTrue(report["benchmarks"]["cold_version_client"]["supported"])
        self.assertTrue(report["benchmarks"]["cold_help"]["supported"])
        self.assertTrue(report["benchmarks"]["list_10k_jsonpath"]["supported"])
        self.assertTrue(report["benchmarks"]["list_10k_wide"]["supported"])
        for name in ("cold_complete", "kustomize_build"):
            rec = report["benchmarks"][name]
            self.assertFalse(rec["supported"], name)
            self.assertEqual(rec["iterations"], 0, name)
            self.assertEqual(rec["exit_code"], 1, name)
            self.assertIsNone(rec["min_ms"], name)
            self.assertIsNone(rec["p50_ms"], name)
            self.assertIsNone(rec["p95_ms"], name)
            self.assertIsNone(rec["peak_rss_kib"], name)
            self.assertIn("unimplemented", rec["error"], name)

    def test_run_rejects_bad_arguments(self):
        stub = write_stub(self.tmp)
        out = self.tmp / "bad.json"
        code, _, stderr = self.run_bench_cli(
            "run", "--bin", str(stub), "--out", str(out), "--iterations", "0"
        )
        self.assertEqual(code, 2)
        self.assertIn("--iterations", stderr)
        code, _, stderr = self.run_bench_cli(
            "run", "--bin", str(self.tmp / "missing"), "--out", str(out)
        )
        self.assertEqual(code, 2)
        self.assertIn("not found", stderr)
        code, _, stderr = self.run_bench_cli(
            "run",
            "--bin",
            str(stub),
            "--out",
            str(out),
            "--iterations",
            "1",
            "--kustomize-dir",
            str(self.tmp / "no-such-dir"),
        )
        self.assertEqual(code, 2)
        self.assertIn("--kustomize-dir", stderr)
        code, _, stderr = self.run_bench_cli(
            "run",
            "--bin",
            str(stub),
            "--out",
            str(out),
            "--iterations",
            "1",
            "--pod-count",
            "0",
        )
        self.assertEqual(code, 2)
        self.assertIn("--pod-count", stderr)
        code, _, stderr = self.run_bench_cli(
            "run",
            "--bin",
            str(stub),
            "--out",
            str(out),
            "--iterations",
            "1",
            "--list-iterations",
            "0",
        )
        self.assertEqual(code, 2)
        self.assertIn("--list-iterations", stderr)


class TestDiffCommand(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.baseline = make_report(
            bin_path="/usr/bin/go-kubectl",
            version="Client Version: v1.37.2",
            size_bytes=1000,
            benchmarks={
                "cold_version_client": supported_rec(100.0, 200),
                "cold_help": supported_rec(50.0, 100),
                "cold_complete": unsupported_rec("missing"),
            },
        )
        self.candidate = make_report(
            bin_path="/usr/bin/kctl",
            version="Client Version: v0.1.0",
            size_bytes=250,
            benchmarks={
                "cold_version_client": supported_rec(25.0, 50),
                "cold_help": unsupported_rec("not implemented"),
                "cold_complete": unsupported_rec("not implemented"),
            },
        )

    def tearDown(self):
        self._tmp.cleanup()

    def test_compute_diff_ratios(self):
        diff = bench.compute_diff(self.baseline, self.candidate)
        self.assertEqual(diff["schema_version"], 1)
        self.assertEqual(diff["binary_size_ratio"], 4.0)
        cold = diff["benchmarks"]["cold_version_client"]
        self.assertEqual(cold["status"], "ok")
        self.assertEqual(cold["baseline_p50_ms"], 100.0)
        self.assertEqual(cold["candidate_p50_ms"], 25.0)
        self.assertEqual(cold["speedup_ratio"], 4.0)
        self.assertEqual(cold["baseline_peak_rss_kib"], 200)
        self.assertEqual(cold["candidate_peak_rss_kib"], 50)
        self.assertEqual(cold["peak_rss_ratio"], 4.0)

        help_rec = diff["benchmarks"]["cold_help"]
        self.assertEqual(help_rec["status"], "candidate_unsupported")
        self.assertIsNone(help_rec["speedup_ratio"])
        self.assertIsNone(help_rec["peak_rss_ratio"])
        self.assertIsNone(help_rec["candidate_p50_ms"])
        self.assertEqual(help_rec["baseline_p50_ms"], 50.0)

        complete = diff["benchmarks"]["cold_complete"]
        self.assertEqual(complete["status"], "unsupported_both")
        self.assertIsNone(complete["speedup_ratio"])

    def test_diff_cli_json_output(self):
        base_path = self.tmp / "base.json"
        cand_path = self.tmp / "cand.json"
        base_path.write_text(bench.dumps_report(self.baseline), encoding="utf-8")
        cand_path.write_text(bench.dumps_report(self.candidate), encoding="utf-8")
        out = io.StringIO()
        err = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = bench.main(["diff", str(base_path), str(cand_path), "--json"])
        self.assertEqual(code, 0, err.getvalue())
        parsed = json.loads(out.getvalue())
        self.assertEqual(parsed["binary_size_ratio"], 4.0)
        self.assertEqual(
            parsed["benchmarks"]["cold_version_client"]["speedup_ratio"], 4.0
        )
        self.assertEqual(parsed["baseline"]["bin_path"], "/usr/bin/go-kubectl")

    def test_diff_cli_table_output(self):
        base_path = self.tmp / "base.json"
        cand_path = self.tmp / "cand.json"
        base_path.write_text(bench.dumps_report(self.baseline), encoding="utf-8")
        cand_path.write_text(bench.dumps_report(self.candidate), encoding="utf-8")
        out = io.StringIO()
        err = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = bench.main(["diff", str(base_path), str(cand_path)])
        self.assertEqual(code, 0, err.getvalue())
        table = out.getvalue()
        self.assertIn("cold_version_client", table)
        self.assertIn("4.000x", table)
        self.assertIn("candidate_unsupported", table)
        self.assertIn("n/a", table)

    def test_diff_zero_denominator_and_schema_validation(self):
        cand = make_report(
            bin_path="/usr/bin/kctl",
            version="v0",
            size_bytes=0,
            benchmarks={
                "cold_version_client": supported_rec(0.0, 0),
                "cold_help": supported_rec(50.0, 100),
                "cold_complete": unsupported_rec(),
            },
        )
        diff = bench.compute_diff(self.baseline, cand)
        self.assertIsNone(diff["binary_size_ratio"])
        self.assertIsNone(diff["benchmarks"]["cold_version_client"]["speedup_ratio"])
        self.assertIsNone(diff["benchmarks"]["cold_version_client"]["peak_rss_ratio"])

        bad = dict(self.baseline)
        bad["schema_version"] = 99
        with self.assertRaises(bench.BenchError):
            bench.compute_diff(bad, self.candidate)

        base_path = self.tmp / "bad.json"
        base_path.write_text(json.dumps(bad), encoding="utf-8")
        cand_path = self.tmp / "cand.json"
        cand_path.write_text(json.dumps(self.candidate), encoding="utf-8")
        out = io.StringIO()
        err = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = bench.main(["diff", str(base_path), str(cand_path)])
        self.assertEqual(code, 2)
        self.assertIn("schema_version", err.getvalue())


class TestPodBenchServer(unittest.TestCase):
    AGGREGATED_ACCEPT = (
        "application/json;g=apidiscovery.k8s.io;v=v2;as=APIGroupDiscoveryList,"
        "application/json"
    )
    TABLE_ACCEPT = "application/json;as=Table;v=v1;g=meta.k8s.io,application/json"

    def setUp(self):
        self.server = bench.PodBenchServer(pod_count=10)
        self.server.start()

    def tearDown(self):
        self.server.stop()

    def fetch(
        self,
        path: str,
        *,
        accept: str | None = None,
        method: str = "GET",
    ) -> tuple[int, str, bytes]:
        headers = {}
        if accept is not None:
            headers["Accept"] = accept
        request = urllib.request.Request(
            self.server.base_url + path,
            headers=headers,
            method=method,
        )
        with urllib.request.urlopen(request, timeout=5) as response:
            return (
                response.status,
                response.headers.get("Content-Type", ""),
                response.read(),
            )

    def test_aggregated_and_legacy_discovery(self):
        self.assertTrue(self.server.base_url.startswith("http://127.0.0.1:"))
        self.assertGreater(self.server.port, 0)
        sizes = self.server.payload_sizes
        self.assertGreater(sizes["pod_list_bytes"], 0)
        self.assertGreater(sizes["table_bytes"], 0)

        status, content_type, body = self.fetch(
            "/api", accept=self.AGGREGATED_ACCEPT
        )
        self.assertEqual(status, 200)
        self.assertIn("as=APIGroupDiscoveryList", content_type)
        doc = json.loads(body)
        self.assertEqual(doc["kind"], "APIGroupDiscoveryList")
        self.assertEqual(doc["apiVersion"], "apidiscovery.k8s.io/v2")
        resources = doc["items"][0]["versions"][0]["resources"]
        self.assertIn("pods", [entry["resource"] for entry in resources])

        status, content_type, body = self.fetch("/api", accept="application/json")
        self.assertEqual(status, 200)
        self.assertEqual(content_type, "application/json")
        legacy = json.loads(body)
        self.assertEqual(legacy["kind"], "APIVersions")
        self.assertEqual(legacy["versions"], ["v1"])

        status, content_type, body = self.fetch(
            "/apis", accept=self.AGGREGATED_ACCEPT
        )
        self.assertEqual(status, 200)
        self.assertIn("as=APIGroupDiscoveryList", content_type)
        apis_doc = json.loads(body)
        self.assertEqual(apis_doc["kind"], "APIGroupDiscoveryList")
        self.assertEqual(apis_doc["items"][0]["metadata"]["name"], "apps")

        status, _, body = self.fetch("/apis", accept="application/json")
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body)["kind"], "APIGroupList")

        status, _, body = self.fetch("/api/v1")
        self.assertEqual(status, 200)
        core = json.loads(body)
        self.assertEqual(core["kind"], "APIResourceList")
        self.assertIn("pods", [entry["name"] for entry in core["resources"]])

        status, _, body = self.fetch("/apis/apps/v1")
        self.assertEqual(status, 200)
        self.assertIn("deployments", body.decode("utf-8"))

        status, _, body = self.fetch("/version")
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body)["gitVersion"], "v1.37.2")

        status, _, body = self.fetch("/api", accept=self.AGGREGATED_ACCEPT, method="HEAD")
        self.assertEqual(status, 200)
        self.assertEqual(body, b"")

        with self.assertRaises(urllib.error.HTTPError) as ctx:
            self.fetch("/api/v1/no-such-resource")
        self.assertEqual(ctx.exception.code, 404)
        ctx.exception.close()

    def test_pod_list_and_table_payloads_are_deterministic(self):
        status, content_type, body = self.fetch(
            "/api/v1/pods?limit=500", accept="application/json"
        )
        self.assertEqual(status, 200)
        self.assertEqual(content_type, "application/json")
        pod_list = json.loads(body)
        self.assertEqual(pod_list["kind"], "PodList")
        self.assertEqual(len(pod_list["items"]), 10)
        names = [item["metadata"]["name"] for item in pod_list["items"]]
        self.assertEqual(names[0], "pod-00000")
        self.assertEqual(names[-1], "pod-00009")
        phases = [item["status"]["phase"] for item in pod_list["items"]]
        self.assertEqual(phases[:9], ["Running"] * 9)
        self.assertEqual(phases[9], "Pending")

        status, _, table_body = self.fetch(
            "/api/v1/pods", accept=self.TABLE_ACCEPT
        )
        self.assertEqual(status, 200)
        table = json.loads(table_body)
        self.assertEqual(table["kind"], "Table")
        self.assertEqual(table["apiVersion"], "meta.k8s.io/v1")
        self.assertEqual(len(table["columnDefinitions"]), 9)
        self.assertEqual(len(table["rows"]), 10)
        self.assertEqual(len(table["rows"][0]["cells"]), 9)
        self.assertEqual(table["rows"][0]["cells"][0], "pod-00000")
        self.assertEqual(
            table["rows"][0]["object"]["metadata"]["namespace"], "ns-00"
        )
        self.assertEqual(table["rows"][1]["object"]["metadata"]["namespace"], "ns-01")
        self.assertTrue(
            any(col["priority"] == 1 for col in table["columnDefinitions"])
        )

        # Namespaced path and query strings both resolve to the same payloads.
        status, _, namespaced_body = self.fetch(
            "/api/v1/namespaces/ns-00/pods?limit=500"
        )
        self.assertEqual(status, 200)
        self.assertEqual(namespaced_body, body)

        # Payloads are byte-for-byte deterministic across rebuilds.
        pod_a, table_a = bench.build_pod_list_payloads(10)
        pod_b, table_b = bench.build_pod_list_payloads(10)
        self.assertEqual(pod_a, pod_b)
        self.assertEqual(table_a, table_b)
        self.assertEqual(pod_a, body)
        self.assertEqual(table_a, table_body)

        with self.assertRaises(bench.BenchError):
            bench.build_pod_list_payloads(0)


def gate_reports() -> tuple[dict, dict]:
    baseline = make_report(
        bin_path="/usr/bin/go-kubectl",
        version="Client Version: v1.37.2",
        size_bytes=80_000_000,
        benchmarks={
            "cold_version_client": supported_rec(80.0, 145_000),
            "cold_help": supported_rec(80.0, 145_000),
            "cold_complete": supported_rec(80.0, 145_000),
            "kustomize_build": supported_rec(150.0, 180_000),
            "list_10k_jsonpath": supported_rec(400.0, 220_000),
            "list_10k_wide": supported_rec(500.0, 260_000),
        },
    )
    candidate = make_report(
        bin_path="/usr/bin/kctl",
        version="Client Version: v0.1.0 (kctl)",
        size_bytes=8 * 1024 * 1024,
        benchmarks={
            "cold_version_client": supported_rec(1.5, 2_000),
            "cold_help": supported_rec(1.5, 2_000),
            "cold_complete": supported_rec(2.0, 2_500),
            "kustomize_build": supported_rec(25.0, 50_000),
            "list_10k_jsonpath": supported_rec(80.0, 60_000),
            "list_10k_wide": supported_rec(100.0, 80_000),
        },
    )
    return baseline, candidate


class TestGateCheck(unittest.TestCase):
    EXPECTED_CRITERIA = {
        "cold_version_client.p50_ms",
        "cold_complete.p50_ms",
        "kustomize_build.speedup",
        "kustomize_build.rss_ratio",
        "list_10k_jsonpath.speedup",
        "list_10k_jsonpath.rss_ratio",
        "list_10k_wide.speedup",
        "list_10k_wide.rss_ratio",
        "binary.binary_size_bytes",
    }

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def gate_cli(self, baseline: dict, candidate: dict) -> tuple[int, str, str]:
        base_path = self.tmp / "baseline.json"
        cand_path = self.tmp / "candidate.json"
        base_path.write_text(bench.dumps_report(baseline), encoding="utf-8")
        cand_path.write_text(bench.dumps_report(candidate), encoding="utf-8")
        out = io.StringIO()
        err = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = bench.main(
                [
                    "gate-check",
                    "--baseline",
                    str(base_path),
                    "--candidate",
                    str(cand_path),
                ]
            )
        return code, out.getvalue(), err.getvalue()

    def test_gate_check_passes_all_phase4_budgets(self):
        baseline, candidate = gate_reports()
        result = bench.compute_gate_check(baseline, candidate)
        self.assertTrue(result["passed"])
        criteria = {item["name"]: item for item in result["criteria"]}
        self.assertEqual(set(criteria), self.EXPECTED_CRITERIA)
        self.assertTrue(all(item["passed"] for item in result["criteria"]))
        self.assertEqual(criteria["cold_version_client.p50_ms"]["budget"], 3.0)
        self.assertEqual(criteria["cold_complete.p50_ms"]["budget"], 3.0)
        self.assertEqual(criteria["kustomize_build.speedup"]["budget"], 5.0)
        self.assertEqual(criteria["kustomize_build.rss_ratio"]["budget"], 3.0)
        self.assertEqual(criteria["list_10k_jsonpath.speedup"]["budget"], 4.0)
        self.assertEqual(criteria["list_10k_jsonpath.rss_ratio"]["budget"], 3.0)
        self.assertEqual(criteria["list_10k_wide.speedup"]["budget"], 4.0)
        self.assertEqual(criteria["list_10k_wide.rss_ratio"]["budget"], 3.0)
        self.assertEqual(
            criteria["binary.binary_size_bytes"]["budget"], 12 * 1024 * 1024
        )

        code, stdout, stderr = self.gate_cli(baseline, candidate)
        self.assertEqual(code, 0, stderr)
        self.assertIn("gate-perf-alloc Phase-4 qualification: PASS", stdout)
        self.assertNotIn("FAIL", stdout)
        for name in self.EXPECTED_CRITERIA:
            self.assertIn(name, stdout)
        table = bench.format_gate_table(result)
        self.assertIn("gate-perf-alloc Phase-4 qualification: PASS", table)
        self.assertIn("12,582,912 B (12.00 MiB)", table)

    def test_gate_check_fails_each_budget(self):
        baseline, candidate = gate_reports()
        cases = [
            ("cold_version_client.p50_ms", ("cold_version_client", "p50_ms", 3.5)),
            ("cold_complete.p50_ms", ("cold_complete", "p50_ms", 3.5)),
            ("kustomize_build.speedup", ("kustomize_build", "p50_ms", 40.0)),
            ("kustomize_build.rss_ratio", ("kustomize_build", "peak_rss_kib", 70_000)),
            ("list_10k_jsonpath.speedup", ("list_10k_jsonpath", "p50_ms", 120.0)),
            (
                "list_10k_jsonpath.rss_ratio",
                ("list_10k_jsonpath", "peak_rss_kib", 90_000),
            ),
            ("list_10k_wide.speedup", ("list_10k_wide", "p50_ms", 150.0)),
            ("list_10k_wide.rss_ratio", ("list_10k_wide", "peak_rss_kib", 100_000)),
        ]
        for criterion, (bench_name, field, value) in cases:
            with self.subTest(criterion=criterion):
                bad = copy.deepcopy(candidate)
                bad["benchmarks"][bench_name][field] = value
                result = bench.compute_gate_check(baseline, bad)
                self.assertFalse(result["passed"])
                criteria = {item["name"]: item for item in result["criteria"]}
                self.assertFalse(criteria[criterion]["passed"])
                code, stdout, stderr = self.gate_cli(baseline, bad)
                self.assertEqual(code, 1, stderr)
                self.assertIn("qualification: FAIL", stdout)
                self.assertIn(criterion, stdout)
                self.assertIn("failed criteria:", stdout)

        oversized = copy.deepcopy(candidate)
        oversized["binary"]["binary_size_bytes"] = 12 * 1024 * 1024 + 1
        result = bench.compute_gate_check(baseline, oversized)
        self.assertFalse(result["passed"])
        criteria = {item["name"]: item for item in result["criteria"]}
        self.assertFalse(criteria["binary.binary_size_bytes"]["passed"])
        code, stdout, _ = self.gate_cli(baseline, oversized)
        self.assertEqual(code, 1)
        self.assertIn("binary.binary_size_bytes", stdout)

        missing = copy.deepcopy(candidate)
        del missing["benchmarks"]["list_10k_jsonpath"]
        result = bench.compute_gate_check(baseline, missing)
        self.assertFalse(result["passed"])
        criteria = {item["name"]: item for item in result["criteria"]}
        self.assertFalse(criteria["list_10k_jsonpath.speedup"]["passed"])
        self.assertFalse(criteria["list_10k_jsonpath.rss_ratio"]["passed"])
        self.assertIsNone(criteria["list_10k_jsonpath.speedup"]["actual"])

        unsupported = copy.deepcopy(candidate)
        unsupported["benchmarks"]["cold_complete"] = unsupported_rec("missing")
        result = bench.compute_gate_check(baseline, unsupported)
        self.assertFalse(result["passed"])
        criteria = {item["name"]: item for item in result["criteria"]}
        self.assertFalse(criteria["cold_complete.p50_ms"]["passed"])

    def test_gate_check_accepts_exact_budget_boundaries(self):
        baseline, candidate = gate_reports()
        exact = copy.deepcopy(candidate)
        exact["benchmarks"]["cold_version_client"]["p50_ms"] = 3.0
        exact["benchmarks"]["cold_complete"]["p50_ms"] = 3.0
        exact["benchmarks"]["kustomize_build"]["p50_ms"] = 30.0  # 150 / 30 = 5.0x
        exact["benchmarks"]["kustomize_build"]["peak_rss_kib"] = 60_000  # 3.0x
        exact["benchmarks"]["list_10k_jsonpath"]["p50_ms"] = 100.0  # 4.0x
        exact["benchmarks"]["list_10k_jsonpath"]["peak_rss_kib"] = 73_333  # >3x
        exact["benchmarks"]["list_10k_wide"]["p50_ms"] = 125.0  # 4.0x
        exact["benchmarks"]["list_10k_wide"]["peak_rss_kib"] = 86_667  # >3x
        exact["binary"]["binary_size_bytes"] = 12 * 1024 * 1024
        result = bench.compute_gate_check(baseline, exact)
        self.assertTrue(result["passed"], result)
        code, stdout, stderr = self.gate_cli(baseline, exact)
        self.assertEqual(code, 0, stderr)
        self.assertIn("qualification: PASS", stdout)


if __name__ == "__main__":
    unittest.main()
