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


def write_kubeconfig(path: Path, server_url: str) -> None:
    path.write_text(
        "apiVersion: v1\n"
        "kind: Config\n"
        "current-context: live-test\n"
        "clusters:\n"
        "- name: live-test\n"
        "  cluster:\n"
        f"    server: {server_url}\n"
        "contexts:\n"
        "- name: live-test\n"
        "  context:\n"
        "    cluster: live-test\n"
        "    user: live-test\n"
        "    namespace: default\n"
        "users:\n"
        "- name: live-test\n"
        "  user:\n"
        "    token: conformance-token\n",
        encoding="utf-8",
    )


class LiveE2ETest(unittest.TestCase):
    def test_write_junit_xml_round_trips_through_ingest_parser(self) -> None:
        report = {
            "schema_version": 1,
            "suite": "kctl-live-e2e",
            "summary": ratchet.summarize_report([
                {"id": "live-e2e/protobuf/ok", "status": "pass"},
                {"id": "live-e2e/protobuf/bad", "status": "fail"},
                {"id": "live-e2e/json/skip", "status": "skipped"},
            ]),
            "tests": [
                {"id": "live-e2e/protobuf/ok", "status": "pass", "duration_ms": 1.5},
                {"id": "live-e2e/protobuf/bad", "status": "fail", "duration_ms": 2.0,
                 "message": "boom\nsecond line"},
                {"id": "live-e2e/json/skip", "status": "skipped", "duration_ms": 0.5,
                 "message": "not applicable"},
            ],
        }
        with tempfile.TemporaryDirectory() as raw_tmp:
            junit = Path(raw_tmp) / "live.xml"
            ratchet.write_junit_xml(report, junit)
            parsed = ratchet.parse_junit_xml(junit)
            by_id = {entry["id"]: entry for entry in parsed["tests"]}
            self.assertEqual(by_id["live-e2e/protobuf/ok"]["status"], "pass")
            self.assertEqual(by_id["live-e2e/protobuf/bad"]["status"], "fail")
            self.assertIn("boom", by_id["live-e2e/protobuf/bad"]["message"])
            self.assertEqual(by_id["live-e2e/json/skip"]["status"], "skipped")

    def test_live_e2e_against_mock_apiserver_both_wire_modes(self) -> None:
        if not (REAL_KCTL.is_file() and os.access(REAL_KCTL, os.X_OK)):
            self.skipTest(f"compiled kctl binary not present at {REAL_KCTL}")
        server = ratchet.MockServer()
        server.start()
        try:
            with tempfile.TemporaryDirectory() as raw_tmp:
                tmp = Path(raw_tmp)
                kubeconfig = tmp / "kubeconfig.yaml"
                write_kubeconfig(kubeconfig, server.base_url)
                go_kubectl = Path(ratchet.DEFAULT_GO_KUBECTL)
                if not (go_kubectl.is_file() and os.access(go_kubectl, os.X_OK)):
                    go_kubectl = tmp / "go-kubectl-fallback"
                    go_kubectl.write_text(
                        f'#!/bin/sh\nexec "{REAL_KCTL}" "$@"\n', encoding="utf-8"
                    )
                    go_kubectl.chmod(0o755)
                junit = tmp / "live-junit.xml"
                report_path = tmp / "live-report.json"
                proc = run_cli(
                    "live-e2e",
                    "--kctl", str(REAL_KCTL),
                    "--kubeconfig", str(kubeconfig),
                    "--namespace-prefix", "kctl-e2e-test",
                    "--go-kubectl", str(go_kubectl),
                    "--junit-out", str(junit),
                    "--report", str(report_path),
                    timeout=240.0,
                )
                self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
                report = json.loads(report_path.read_text(encoding="utf-8"))
                ratchet.validate_report(report, str(report_path))
                self.assertEqual(report["suite"], "kctl-live-e2e")
                self.assertEqual(report["wire_modes"], ["protobuf", "json"])
                self.assertEqual(report["summary"]["fail"], 0)
                self.assertEqual(report["summary"]["skipped"], 0)
                catalog = [name for name, _ in ratchet.live_e2e_catalog()]
                expected_ids = sorted(
                    f"live-e2e/{wire}/{name}"
                    for wire in ("protobuf", "json")
                    for name in catalog
                )
                self.assertEqual(sorted(t["id"] for t in report["tests"]), expected_ids)
                self.assertTrue(junit.is_file())
                self.assertGreater(junit.stat().st_size, 0)
                # JUnit output feeds directly into ingest-junit / check.
                parsed = ratchet.parse_junit_xml(junit)
                self.assertEqual(parsed["summary"]["fail"], 0)
                self.assertEqual(parsed["summary"]["skipped"], 0)
                self.assertEqual(parsed["summary"]["total"], len(expected_ids))
                ledger_copy = tmp / "ledger.toml"
                live_id = "live-e2e/protobuf/version"
                write_ledger(ledger_copy, [(live_id, "pending")])
                ingest = run_cli(
                    "ingest-junit", "--junit", str(junit), "--ledger", str(ledger_copy),
                    "--promote",
                )
                self.assertEqual(ingest.returncode, 0, ingest.stderr + ingest.stdout)
                promoted = tomllib.loads(ledger_copy.read_text(encoding="utf-8"))
                self.assertEqual(promoted["tests"][0]["status"], "pass")
                # Default pass negotiates protobuf; JSON pass never Offer protobuf.
                by_id = {t["id"]: t for t in report["tests"]}
                pb_ns = by_id["live-e2e/protobuf/version"]["namespace"]
                js_ns = by_id["live-e2e/json/version"]["namespace"]
                self.assertNotEqual(pb_ns, js_ns)
                headers = list(server.state.request_headers)
                pb_accepts = [
                    accept for _, path, accept in headers
                    if f"/namespaces/{pb_ns}" in path
                ]
                js_accepts = [
                    accept for _, path, accept in headers
                    if f"/namespaces/{js_ns}" in path
                ]
                self.assertTrue(pb_accepts and js_accepts)
                self.assertTrue(
                    any("application/vnd.kubernetes.protobuf" in accept for accept in pb_accepts),
                    f"default wire mode did not negotiate protobuf: {pb_accepts[:5]!r}",
                )
                self.assertFalse(
                    any("kubernetes.protobuf" in accept for accept in js_accepts),
                    f"JSON wire mode leaked protobuf Accept: {js_accepts[:5]!r}",
                )
                # Temporary namespaces were deleted cleanly.
                with server.state.lock:
                    remaining = [
                        (obj.get("metadata") or {}).get("name", "")
                        for obj in server.state.matching("", "v1", "namespaces", None)
                    ]
                self.assertFalse(
                    [name for name in remaining if name.startswith("kctl-e2e-test-")],
                    f"live-e2e left namespaces behind: {remaining}",
                )
        finally:
            server.stop()

    def test_live_e2e_requires_existing_kubeconfig(self) -> None:
        proc = run_cli(
            "live-e2e", "--kctl", sys.executable,
            "--kubeconfig", "/nonexistent/kubeconfig",
        )
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("kubeconfig not found", proc.stderr)


if __name__ == "__main__":
    unittest.main()
