#!/usr/bin/env python3
"""Unit and end-to-end tests for kubectl/tools/conformance/ratchet.py.

Run:
  python3 -m unittest -v kubectl/tools/conformance/test_ratchet.py
"""

from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import ratchet  # noqa: E402

RATCHET = HERE / "ratchet.py"
LEDGER = HERE / "ledger.toml"
REAL_KCTL = ratchet.DEFAULT_KCTL


def run_cli(*args: str, timeout: float = 120.0) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(RATCHET), *args],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=timeout,
        check=False,
    )


def write_ledger(path: Path, entries: list[tuple[str, str]]) -> None:
    data = {
        "schema_version": 1,
        "kubernetes_version": "v1.37.2",
        "kustomize_version": "v5.8.1",
        "tests": [
            {"id": test_id, "status": status, "track": "test"}
            for test_id, status in entries
        ],
    }
    ratchet.write_ledger(path, data)


def write_report(path: Path, entries: list[tuple[str, str]]) -> None:
    tests = [
        {"id": test_id, "status": status, "track": "test", "message": ""}
        for test_id, status in entries
    ]
    report = {
        "schema_version": 1,
        "suite": "test",
        "summary": ratchet.summarize_report(tests),
        "tests": tests,
    }
    path.write_text(json.dumps(report), encoding="utf-8")


def write_junit(path: Path, cases: list[tuple[str, str, str]]) -> None:
    body = []
    for name, status, message in cases:
        if status == "fail":
            body.append(
                f'<testcase name="{name}" status="failed">'
                f"<failure message=\"{message}\">trace</failure></testcase>"
            )
        elif status == "skipped":
            body.append(
                f'<testcase name="{name}" status="skipped">'
                f"<skipped message=\"{message}\"/></testcase>"
            )
        else:
            body.append(f'<testcase name="{name}" status="passed"/>')
    path.write_text(
        "<testsuites><testsuite name=\"conformance\">"
        + "".join(body)
        + "</testsuite></testsuites>",
        encoding="utf-8",
    )


class LedgerAndRatchetTest(unittest.TestCase):
    def test_shipped_ledger_pins_schema_and_covers_catalog(self) -> None:
        ledger = ratchet.load_ledger(LEDGER)
        self.assertEqual(ledger["schema_version"], 1)
        self.assertEqual(ledger["kubernetes_version"], "v1.37.2")
        self.assertEqual(ledger["kustomize_version"], "v5.8.1")
        ids = [entry["id"] for entry in ledger["tests"]]
        self.assertEqual(sorted(ids), sorted(ratchet.all_test_ids()))
        for entry in ledger["tests"]:
            self.assertIn(entry["status"], {"pass", "pending"})
            self.assertTrue(entry["id"])
        # Serialization is deterministic and round-trips through tomllib.
        first = ratchet.serialize_ledger(ledger)
        second = ratchet.serialize_ledger(tomllib.loads(first))
        self.assertEqual(first, second)

    def test_check_detects_pass_to_fail_regression(self) -> None:
        with tempfile.TemporaryDirectory() as raw_tmp:
            tmp = Path(raw_tmp)
            ledger = tmp / "ledger.toml"
            report = tmp / "report.json"
            write_ledger(ledger, [("suite/a", "pass"), ("suite/b", "pending")])
            write_report(report, [("suite/a", "fail"), ("suite/b", "pass")])
            proc = run_cli("check", "--ledger", str(ledger), "--report", str(report))
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("REGRESSION", proc.stderr)
            self.assertIn("suite/a", proc.stderr)

    def test_check_detects_missing_pass_and_skipped_regression(self) -> None:
        with tempfile.TemporaryDirectory() as raw_tmp:
            tmp = Path(raw_tmp)
            ledger = tmp / "ledger.toml"
            write_ledger(ledger, [("suite/a", "pass"), ("suite/b", "pass")])
            missing = tmp / "missing.json"
            write_report(missing, [("suite/a", "pass")])
            proc = run_cli("check", "--ledger", str(ledger), "--report", str(missing))
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("suite/b", proc.stderr)
            self.assertIn("missing", proc.stderr)
            skipped = tmp / "skipped.json"
            write_report(skipped, [("suite/a", "skipped"), ("suite/b", "pass")])
            proc = run_cli("check", "--ledger", str(ledger), "--report", str(skipped))
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("suite/a", proc.stderr)

    def test_check_allows_pending_to_pass_and_promotes_deterministically(self) -> None:
        with tempfile.TemporaryDirectory() as raw_tmp:
            tmp = Path(raw_tmp)
            ledger = tmp / "ledger.toml"
            write_ledger(ledger, [("suite/a", "pass"), ("suite/b", "pending"), ("suite/c", "pending")])
            report = tmp / "report.json"
            write_report(report, [("suite/a", "pass"), ("suite/b", "pass"), ("suite/c", "skipped")])
            proc = run_cli("check", "--ledger", str(ledger), "--report", str(report))
            self.assertEqual(proc.returncode, 0, proc.stderr)
            # promote via ingest-junit, keeping pending/skipped entries pending
            junit = tmp / "junit.xml"
            write_junit(junit, [
                ("suite/a", "pass", ""),
                ("suite/b", "pass", ""),
                ("suite/c", "skipped", "not run"),
            ])
            first = run_cli("ingest-junit", "--junit", str(junit), "--ledger", str(ledger), "--promote")
            self.assertEqual(first.returncode, 0, first.stderr)
            first_bytes = ledger.read_bytes()
            parsed = tomllib.loads(first_bytes.decode("utf-8"))
            statuses = {entry["id"]: entry["status"] for entry in parsed["tests"]}
            self.assertEqual(statuses, {"suite/a": "pass", "suite/b": "pass", "suite/c": "pending"})
            # A second identical promote is byte-for-byte deterministic.
            second = run_cli("ingest-junit", "--junit", str(junit), "--ledger", str(ledger), "--promote")
            self.assertEqual(second.returncode, 0, second.stderr)
            self.assertEqual(ledger.read_bytes(), first_bytes)

    def test_check_validates_schema(self) -> None:
        with tempfile.TemporaryDirectory() as raw_tmp:
            tmp = Path(raw_tmp)
            ledger = tmp / "ledger.toml"
            report = tmp / "report.json"
            write_report(report, [("suite/a", "pass")])
            ledger.write_text('schema_version = 1\n[[tests]]\nid = "suite/a"\nstatus = "fail"\n', encoding="utf-8")
            proc = run_cli("check", "--ledger", str(ledger), "--report", str(report))
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("invalid status", proc.stderr)
            ledger.write_text('schema_version = 99\n[[tests]]\nid = "suite/a"\nstatus = "pass"\n', encoding="utf-8")
            proc = run_cli("check", "--ledger", str(ledger), "--report", str(report))
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("schema_version", proc.stderr)

    def test_ingest_junit_parses_pass_fail_skipped_and_catches_regressions(self) -> None:
        with tempfile.TemporaryDirectory() as raw_tmp:
            tmp = Path(raw_tmp)
            junit = tmp / "junit_01.xml"
            write_junit(junit, [
                ("suite/pass", "pass", ""),
                ("[It] suite/fail", "fail", "boom"),
                ("suite/skip", "skipped", "skipped in run"),
            ])
            report = ratchet.parse_junit_xml(junit)
            by_id = {entry["id"]: entry for entry in report["tests"]}
            self.assertEqual(by_id["suite/pass"]["status"], "pass")
            self.assertEqual(by_id["suite/fail"]["status"], "fail")
            self.assertEqual(by_id["suite/skip"]["status"], "skipped")
            self.assertIn("boom", by_id["suite/fail"]["message"])

            ledger = tmp / "ledger.toml"
            write_ledger(ledger, [("suite/pass", "pass"), ("suite/fail", "pending"), ("suite/skip", "pending")])
            ok = run_cli("ingest-junit", "--junit", str(junit), "--ledger", str(ledger))
            self.assertEqual(ok.returncode, 0, ok.stderr)
            write_ledger(ledger, [("suite/pass", "pass"), ("suite/fail", "pass"), ("suite/skip", "pending")])
            bad = run_cli("ingest-junit", "--junit", str(junit), "--ledger", str(ledger))
            self.assertNotEqual(bad.returncode, 0)
            self.assertIn("suite/fail", bad.stderr)
            self.assertIn("REGRESSION", bad.stderr)

    def test_ingest_junit_missing_pass_is_regression(self) -> None:
        with tempfile.TemporaryDirectory() as raw_tmp:
            tmp = Path(raw_tmp)
            junit = tmp / "junit.xml"
            write_junit(junit, [("suite/a", "pass", "")])
            ledger = tmp / "ledger.toml"
            write_ledger(ledger, [("suite/a", "pass"), ("suite/b", "pass")])
            proc = run_cli("ingest-junit", "--junit", str(junit), "--ledger", str(ledger))
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("suite/b", proc.stderr)
            self.assertIn("missing", proc.stderr)


class RunCommandTest(unittest.TestCase):
    def _mock_kctl(self, path: Path, *, version_ok: bool = True) -> None:
        script = (
            "#!/bin/sh\n"
            'if [ "$1" = "version" ] && [ "$2" = "--client" ]; then\n'
            + ('  echo "Client Version: v0.1.0 (mock)"\n  exit 0\n'
               if version_ok else '  echo "mock failure" >&2\n  exit 1\n')
            + "fi\n"
            "echo 'mock unsupported' >&2\n"
            "exit 1\n"
        )
        path.write_text(script, encoding="utf-8")
        path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)

    def test_run_with_tiny_mock_binary_and_promote(self) -> None:
        with tempfile.TemporaryDirectory() as raw_tmp:
            tmp = Path(raw_tmp)
            mock = tmp / "mock-kctl"
            self._mock_kctl(mock)
            mock_go = tmp / "mock-go-kubectl"
            self._mock_kctl(mock_go)
            ledger = tmp / "ledger.toml"
            write_ledger(ledger, [("cli/version-client", "pending")])
            report = tmp / "report.json"
            proc = run_cli(
                "run", "--kctl", str(mock), "--go-kubectl", str(mock_go),
                "--ledger", str(ledger), "--report", str(report), "--promote",
                timeout=180.0,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
            data = json.loads(report.read_text(encoding="utf-8"))
            self.assertEqual(data["schema_version"], 1)
            self.assertIn("cli/version-client", [t["id"] for t in data["tests"]])
            parsed = tomllib.loads(ledger.read_text(encoding="utf-8"))
            self.assertEqual(parsed["tests"][0]["status"], "pass")
            first_bytes = ledger.read_bytes()
            # Same run again: once pass, a failing mock must be reported as a regression.
            self._mock_kctl(mock, version_ok=False)
            bad = run_cli(
                "run", "--kctl", str(mock), "--go-kubectl", str(mock_go),
                "--ledger", str(ledger),
                timeout=180.0,
            )
            self.assertNotEqual(bad.returncode, 0)
            self.assertIn("REGRESSION", bad.stderr)
            self.assertIn("cli/version-client", bad.stderr)
            self.assertEqual(ledger.read_bytes(), first_bytes)

    def test_run_against_real_kctl_if_present(self) -> None:
        if not (REAL_KCTL.is_file() and os.access(REAL_KCTL, os.X_OK)):
            # No compiled binary in a clean checkout: the tiny mock end-to-end test
            # above already exercises `run`, `--promote`, report writing and regressions.
            self.skipTest(f"compiled kctl binary not present at {REAL_KCTL}")
        go_kubectl = Path(ratchet.DEFAULT_GO_KUBECTL)
        if not (go_kubectl.is_file() and os.access(go_kubectl, os.X_OK)):
            self.skipTest(f"upstream Go kubectl not present at {go_kubectl}")
        with tempfile.TemporaryDirectory() as raw_tmp:
            tmp = Path(raw_tmp)
            ledger = tmp / "ledger.toml"
            ledger.write_bytes(LEDGER.read_bytes())
            report = tmp / "report.json"
            proc = run_cli(
                "run", "--kctl", str(REAL_KCTL), "--go-kubectl", str(go_kubectl),
                "--ledger", str(ledger), "--report", str(report),
                timeout=180.0,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
            data = json.loads(report.read_text(encoding="utf-8"))
            self.assertEqual(data["schema_version"], 1)
            self.assertEqual(data["summary"]["total"], len(ratchet.all_test_ids()))
            self.assertTrue(data["tests"])
            # Check ledger statuses unchanged and no regression reported.
            self.assertEqual(sorted(t["id"] for t in data["tests"]), sorted(ratchet.all_test_ids()))
            self.assertEqual(data.get("regressions", []), [])
            # Every test in the suite should pass against the real binary.
            failing = [t["id"] for t in data["tests"] if t["status"] != "pass"]
            self.assertEqual(failing, [], proc.stdout + proc.stderr)


if __name__ == "__main__":
    unittest.main()
