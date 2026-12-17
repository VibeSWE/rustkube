#!/usr/bin/env python3
"""Unit tests for kubectl/tools/bench/bench.py (stdlib unittest only)."""

from __future__ import annotations

import contextlib
import io
import json
import os
import re
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import bench  # noqa: E402


STUB_TEMPLATE = """#!/usr/bin/env python3
import os
import sys

UNSUPPORTED = {unsupported!r}

if os.environ.get("KUBECONFIG") != "/dev/null":
    sys.stderr.write("stub: KUBECONFIG must be /dev/null\\n")
    sys.exit(97)

args = sys.argv[1:]
if args[:2] == ["version", "--client"]:
    print("Client Version: v0.0.0-stub")
    print("Kustomize Version: v5.0.0-stub")
    sys.exit(0)
if args == ["--help"]:
    print("stub kubectl help")
    sys.exit(0)
if args[:2] == ["__complete", "get"]:
    if UNSUPPORTED:
        sys.stderr.write("error: unknown or unimplemented command `__complete`\\n")
        sys.exit(1)
    print("get\\tDisplay one or many resources")
    print(":4")
    sys.exit(0)
if len(args) == 2 and args[0] == "kustomize":
    if UNSUPPORTED:
        sys.stderr.write("error: unknown or unimplemented command `kustomize`\\n")
        sys.exit(1)
    if not os.path.isdir(args[1]):
        sys.stderr.write("stub: kustomize dir missing\\n")
        sys.exit(3)
    print("apiVersion: v1")
    print("kind: List")
    sys.exit(0)
sys.stderr.write("stub: unknown command: " + " ".join(args) + "\\n")
sys.exit(2)
"""


def write_stub(directory: Path, name: str = "stub-kctl", unsupported: bool = False) -> Path:
    path = directory / name
    path.write_text(STUB_TEMPLATE.format(unsupported=unsupported), encoding="utf-8")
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
        )
        self.assertEqual(code, 0, stderr)
        self.assertIn("4 supported, 0 unsupported", stdout)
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
            {"cold_version_client", "cold_help", "cold_complete", "kustomize_build"},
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

    def test_run_is_schema_deterministic_across_runs(self):
        stub = write_stub(self.tmp)
        report_a = self.tmp / "a.json"
        report_b = self.tmp / "b.json"
        code_a, _, err_a = self.run_bench_cli(
            "run", "--bin", str(stub), "--out", str(report_a), "--iterations", "2"
        )
        code_b, _, err_b = self.run_bench_cli(
            "run", "--bin", str(stub), "--out", str(report_b), "--iterations", "2"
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
        )
        self.assertEqual(code, 0, stderr)
        self.assertIn("2 supported, 2 unsupported", stdout)
        report = json.loads(report_path.read_text(encoding="utf-8"))
        self.assertTrue(report["benchmarks"]["cold_version_client"]["supported"])
        self.assertTrue(report["benchmarks"]["cold_help"]["supported"])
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


if __name__ == "__main__":
    unittest.main()
