#!/usr/bin/env python3
"""Integration tests for Policy-18 `--rc <manifest>` hooks across all 5 qualifying harnesses."""

from __future__ import annotations

import hashlib
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
RC_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(RC_DIR))
import rc as rc_mod  # noqa: E402


def _make_exec(path: Path, payload: bytes) -> tuple[str, int]:
    path.write_bytes(payload)
    path.chmod(0o755)
    return hashlib.sha256(payload).hexdigest(), len(payload)


def _make_rc_fixture(root: Path, *, tamper: bool = False) -> tuple[Path, Path]:
    """Create a valid Policy-18 RC manifest + matching (or tampered) bin_dir."""
    bin_dir = root / "bin"
    bin_dir.mkdir(parents=True, exist_ok=True)
    binaries_meta: dict[str, dict[str, object]] = {}
    for name, pkg, bin_target in rc_mod.SHIPPED_BINARIES:
        sha, sz = _make_exec(bin_dir / name, f"#!/bin/sh\necho fake-{name}\n".encode("utf-8"))
        binaries_meta[name] = {
            "bin": bin_target,
            "package": pkg,
            "sha256": sha,
            "size_bytes": sz,
        }
    manifest = {
        "schema": rc_mod.SCHEMA_VERSION,
        "rc_id": "rc1",
        "created_utc": "2026-12-08T04:00:00Z",
        "commit": "a" * 40,
        "branch": "t3/wave5-batch",
        "builder": "colab",
        "profile": "release",
        "cargo_profile": {"lto": "fat", "codegen_units": 1},
        "binaries": binaries_meta,
        "results_file": "results.jsonl",
        "multicall_aliases": list(rc_mod.MULTICALL_ALIASES),
        "workspace_tests": {"commit": "a" * 40, "runner_euid": 1001, "junit_sha256": "b" * 64,
                            "tests": 1, "failed": 0, "allowed_reds": [], "finished_utc": "2026-12-08T04:00:00Z"},
    }
    rc_mod.make_alias_links(bin_dir)  # gates stage historical names as `<alias> -> rustkube`
    rc_dir = root / "rc1"
    rc_dir.mkdir(parents=True, exist_ok=True)
    manifest_path = rc_dir / "manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    if tamper:
        (bin_dir / "rustkube-server-single").unlink()  # a regular file under an alias must equal `rustkube`
        _make_exec(bin_dir / "rustkube-server-single", b"#!/bin/sh\necho TAMPERED\n")
    return manifest_path, bin_dir


class TestHarnessRcHooks(unittest.TestCase):
    def test_three_node_ha_refuses_tampered_rc(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            manifest, bin_dir = _make_rc_fixture(root, tamper=True)
            rep = root / "ha-report.json"
            proc = subprocess.run(
                [
                    sys.executable, "-I", "-B",
                    str(REPO_ROOT / "tools" / "three-node-ha" / "test_three_node_ha.py"),
                    "--bin-dir", str(bin_dir),
                    "--rc", str(manifest),
                    "--report-out", str(rep),
                ],
                capture_output=True, text=True, check=False,
            )
            self.assertNotEqual(proc.returncode, 0)
            data = json.loads(rep.read_text(encoding="utf-8"))
            self.assertFalse(data.get("ok"))
            self.assertIn("RC manifest verification failed", str(data.get("error", "")))
            self.assertFalse((manifest.parent / "results.jsonl").exists())

    def test_crash_powerloss_refuses_tampered_rc(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            manifest, bin_dir = _make_rc_fixture(root, tamper=True)
            work = root / "work"
            work.mkdir()
            rep = root / "crash-report.json"
            proc = subprocess.run(
                [
                    sys.executable, "-I", "-B",
                    str(REPO_ROOT / "tools" / "crash-powerloss" / "test_crash_powerloss.py"),
                    "--bin-dir", str(bin_dir),
                    "--work-dir", str(work),
                    "--rc", str(manifest),
                    "--report-out", str(rep),
                ],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(proc.returncode, 2)  # EXIT_REFUSED
            data = json.loads(rep.read_text(encoding="utf-8"))
            self.assertEqual(data.get("outcome"), "REFUSED")
            self.assertIn("RC manifest verification failed", str(data.get("error", "")))
            self.assertFalse((manifest.parent / "results.jsonl").exists())

    def test_operator_stack_refuses_tampered_rc_and_accepts_plan_with_valid_rc(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            # Negative: tampered binary in --rc-bin-dir
            manifest_bad, bin_bad = _make_rc_fixture(root / "bad", tamper=True)
            rep_bad = root / "op-bad.json"
            proc_bad = subprocess.run(
                [
                    sys.executable, "-I", "-B",
                    str(REPO_ROOT / "tools" / "homelab-operator-stack" / "test_operator_stack.py"),
                    "--kubeconfig", str(root / "nonexistent-kc"),
                    "--rc", str(manifest_bad),
                    "--rc-bin-dir", str(bin_bad),
                    "--report-out", str(rep_bad),
                ],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(proc_bad.returncode, 2)
            data_bad = json.loads(rep_bad.read_text(encoding="utf-8"))
            self.assertFalse(data_bad.get("ok"))
            self.assertIn("RC manifest verification failed", str(data_bad.get("error", "")))
            self.assertFalse((manifest_bad.parent / "results.jsonl").exists())

            # Positive: valid RC + matching bin-dir fails later on missing kubeconfig,
            # attaches report["rc"] and records FAIL to results.jsonl.
            manifest_ok, bin_ok = _make_rc_fixture(root / "ok", tamper=False)
            rep_ok = root / "op-ok.json"
            proc_ok = subprocess.run(
                [
                    sys.executable, "-I", "-B",
                    str(REPO_ROOT / "tools" / "homelab-operator-stack" / "test_operator_stack.py"),
                    "--kubeconfig", str(root / "nonexistent-kc"),
                    "--rc", str(manifest_ok),
                    "--rc-bin-dir", str(bin_ok),
                    "--report-out", str(rep_ok),
                ],
                capture_output=True, text=True, check=False,
            )
            self.assertNotEqual(proc_ok.returncode, 0)
            data_ok = json.loads(rep_ok.read_text(encoding="utf-8"))
            self.assertEqual(data_ok.get("rc", {}).get("rc_id"), "rc1")
            results = (manifest_ok.parent / "results.jsonl").read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(results), 1)
            row = json.loads(results[0])
            self.assertEqual(row["gate"], "test-homelab-operator-stack")
            self.assertEqual(row["verdict"], "FAIL")

    def test_release_artifact_qualify_refuses_tampered_rc_and_records_valid_rc(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            manifest_bad, bin_bad = _make_rc_fixture(root / "bad", tamper=True)
            rep_bad = root / "qual-bad.json"
            proc_bad = subprocess.run(
                [
                    sys.executable, "-I", "-B",
                    str(REPO_ROOT / "tools" / "release-artifact-qualify" / "qualify_artifact.py"),
                    "--bin-dir", str(bin_bad),
                    "--no-smoke",
                    "--rc", str(manifest_bad),
                    "--report-out", str(rep_bad),
                ],
                capture_output=True, text=True, check=False,
            )
            self.assertNotEqual(proc_bad.returncode, 0)
            data_bad = json.loads(rep_bad.read_text(encoding="utf-8"))
            self.assertEqual(data_bad.get("verdict"), "FAIL")
            self.assertTrue(any(f.get("code") == "rc-mismatch" for f in data_bad.get("failures", [])))
            self.assertFalse((manifest_bad.parent / "results.jsonl").exists())

            manifest_ok, bin_ok = _make_rc_fixture(root / "ok", tamper=False)
            rep_ok = root / "qual-ok.json"
            proc_ok = subprocess.run(
                [
                    sys.executable, "-I", "-B",
                    str(REPO_ROOT / "tools" / "release-artifact-qualify" / "qualify_artifact.py"),
                    "--bin-dir", str(bin_ok),
                    "--no-smoke",
                    "--rc", str(manifest_ok),
                    "--report-out", str(rep_ok),
                ],
                capture_output=True, text=True, check=False,
            )
            self.assertNotEqual(proc_ok.returncode, 0)  # fake shell scripts fail ELF checks
            data_ok = json.loads(rep_ok.read_text(encoding="utf-8"))
            self.assertEqual(data_ok.get("rc", {}).get("rc_id"), "rc1")
            results = (manifest_ok.parent / "results.jsonl").read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(results), 1)
            row = json.loads(results[0])
            self.assertEqual(row["gate"], "test-release-artifact-qualify")
            self.assertEqual(row["verdict"], "FAIL")

    def test_bench_vs_k3s_baseline_refuses_tampered_rc_and_records_valid_rc(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            manifest_bad, bin_bad = _make_rc_fixture(root / "bad", tamper=True)
            rep_bad = root / "bench-bad.json"
            dummy_base = root / "base.json"
            dummy_base.write_text("{}\n", encoding="utf-8")
            dummy_kc = root / "kc"
            dummy_kc.write_text("apiVersion: v1\n", encoding="utf-8")
            proc_bad = subprocess.run(
                [
                    sys.executable, "-I", "-B",
                    str(REPO_ROOT / "tools" / "bench-vs-k3s-baseline" / "compare_baseline.py"),
                    "--baseline-report", str(dummy_base),
                    "--bin-dir", str(bin_bad),
                    "--kubeconfig", str(dummy_kc),
                    "--rc", str(manifest_bad),
                    "--report-out", str(rep_bad),
                    "--quiet",
                ],
                capture_output=True, text=True, check=False,
            )
            self.assertNotEqual(proc_bad.returncode, 0)
            data_bad = json.loads(rep_bad.read_text(encoding="utf-8"))
            self.assertEqual(data_bad.get("verdict"), "FAIL")
            self.assertTrue(any("RC manifest verification failed" in e for e in data_bad.get("errors", [])))
            self.assertFalse((manifest_bad.parent / "results.jsonl").exists())

            manifest_ok, bin_ok = _make_rc_fixture(root / "ok", tamper=False)
            rep_ok = root / "bench-ok.json"
            proc_ok = subprocess.run(
                [
                    sys.executable, "-I", "-B",
                    str(REPO_ROOT / "tools" / "bench-vs-k3s-baseline" / "compare_baseline.py"),
                    "--baseline-report", str(dummy_base),
                    "--bin-dir", str(bin_ok),
                    "--kubeconfig", str(dummy_kc),
                    "--rc", str(manifest_ok),
                    "--report-out", str(rep_ok),
                    "--quiet",
                ],
                capture_output=True, text=True, check=False,
            )
            self.assertNotEqual(proc_ok.returncode, 0)
            data_ok = json.loads(rep_ok.read_text(encoding="utf-8"))
            self.assertEqual(data_ok.get("rc", {}).get("rc_id"), "rc1")
            results = (manifest_ok.parent / "results.jsonl").read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(results), 1)
            row = json.loads(results[0])
            self.assertEqual(row["gate"], "test-bench-vs-k3s-baseline")
            self.assertEqual(row["verdict"], "FAIL")


if __name__ == "__main__":
    unittest.main()
