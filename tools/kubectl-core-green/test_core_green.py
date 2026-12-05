#!/usr/bin/env python3
"""Offline unit tests for tools/kubectl-core-green/run_core_green.py.

Runs fast (< 1s), requires zero Rust compilation and zero network access,
and is exercised under both normal Python and `PYTHONOPTIMIZE=1` in
`scripts/ci-tier1.sh`.
"""

from __future__ import annotations

import ast
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

TOOL_DIR = Path(__file__).resolve().parent
REPO_ROOT = TOOL_DIR.parents[1]
if str(TOOL_DIR) not in sys.path:
    sys.path.insert(0, str(TOOL_DIR))

import run_core_green as rcg  # noqa: E402


FAKE_VERSIONS = {
    "kubectl": {
        "1.36": {"version": "v1.36.7"},
        "1.37": {"version": "v1.37.3"},
        "1.38": {"version": "v1.38.0-beta.0"},
    }
}


class TestCoreGreenOffline(unittest.TestCase):
    def test_zero_runtime_asserts_in_runner(self) -> None:
        src = (TOOL_DIR / "run_core_green.py").read_text(encoding="utf-8")
        tree = ast.parse(src, str(TOOL_DIR / "run_core_green.py"))
        assert_lines = [node.lineno for node in ast.walk(tree) if isinstance(node, ast.Assert)]
        self.assertEqual(assert_lines, [], f"run_core_green.py must have 0 assert statements: {assert_lines}")

    def test_twelve_canonical_groups_and_scripts_exist(self) -> None:
        self.assertEqual(len(rcg.CORE_GROUPS), 12)
        names = [g.name for g in rcg.CORE_GROUPS]
        self.assertEqual(len(names), len(set(names)))
        for g in rcg.CORE_GROUPS:
            script = REPO_ROOT / g.script_rel
            self.assertTrue(script.is_file(), f"missing runner script: {script}")

    def test_parse_groups_arg(self) -> None:
        self.assertEqual(len(rcg.parse_groups_arg(None)), 12)
        subset = rcg.parse_groups_arg(["crud,watch", "auth", "crud"])
        self.assertEqual([g.name for g in subset], ["crud", "watch", "auth"])
        with self.assertRaises(ValueError):
            rcg.parse_groups_arg(["nonexistent-group"])
        with self.assertRaises(ValueError):
            rcg.parse_groups_arg([", ,"])

    def test_parse_slots_arg(self) -> None:
        self.assertEqual(rcg.parse_slots_arg("", FAKE_VERSIONS), ["1.36", "1.37", "1.38"])
        self.assertEqual(rcg.parse_slots_arg("1.37,1.36,1.37", FAKE_VERSIONS), ["1.37", "1.36"])
        with self.assertRaises(ValueError):
            rcg.parse_slots_arg("1.35", FAKE_VERSIONS)

    def test_parse_group_summary_all_real_formats(self) -> None:
        samples = [
            (
                "discovery",
                "==> [test-kubectl-discovery] summary: 36 passed, 0 failed (10.88s) "
                "[1.36=v1.36.7, 1.37=v1.37.3, 1.38=v1.38.0-beta.0]",
                36,
            ),
            (
                "apply-client",
                "==> [test-kubectl-apply-client] summary: 99 passed, 0 failed (20.03s) "
                "[1.36=v1.36.7, 1.37=v1.37.3, 1.38=v1.38.0-beta.0; kustomize=v5.8.3]",
                99,
            ),
            (
                "port-forward-proxy",
                "==> [test-kubectl-port-forward-proxy] summary: 48 passed, 0 failed (13.92s) "
                "[1.36=v1.36.7, 1.37=v1.37.3, 1.38=v1.38.0-beta.0] [upgrades: spdy/3.1, websocket]",
                48,
            ),
        ]
        for group_name, line, expected_pass in samples:
            group = rcg.CORE_GROUPS_BY_NAME[group_name]
            summary, errs = rcg.parse_group_summary(group, line + "\n", ["1.36", "1.37", "1.38"], FAKE_VERSIONS)
            self.assertIsNotNone(summary)
            self.assertEqual(errs, [])
            if summary is not None:
                self.assertEqual(summary.passed, expected_pass)
                self.assertEqual(summary.failed, 0)

    def test_parse_group_summary_fails_closed(self) -> None:
        crud = rcg.CORE_GROUPS_BY_NAME["crud"]
        # Missing summary
        summary, errs = rcg.parse_group_summary(crud, "no summary here\n", ["1.36"], FAKE_VERSIONS)
        self.assertIsNone(summary)
        self.assertTrue(errs)
        # Zero passed cases
        zero_line = "==> [test-kubectl-crud] summary: 0 passed, 0 failed (1.0s) [1.36=v1.36.7]"
        _s, errs = rcg.parse_group_summary(crud, zero_line, ["1.36"], FAKE_VERSIONS)
        self.assertTrue(any("must be > 0" in e for e in errs))
        # Missing slot
        partial_line = "==> [test-kubectl-crud] summary: 10 passed, 0 failed (1.0s) [1.36=v1.36.7]"
        _s, errs = rcg.parse_group_summary(crud, partial_line, ["1.36", "1.37"], FAKE_VERSIONS)
        self.assertTrue(any("missing required kubectl slot 1.37" in e for e in errs))
        # Non-zero failures
        fail_line = "==> [test-kubectl-crud] summary: 10 passed, 2 failed (1.0s) [1.36=v1.36.7]"
        _s, errs = rcg.parse_group_summary(crud, fail_line, ["1.36"], FAKE_VERSIONS)
        self.assertTrue(any("2 failed" in e for e in errs))

    def test_k3s_golden_corpus_present_for_all_12_x_3(self) -> None:
        errs = rcg.validate_k3s_golden_corpus(
            rcg.DEFAULT_K3S_GOLDEN_DIR,
            list(rcg.CORE_GROUPS),
            ["1.36", "1.37", "1.38"],
        )
        self.assertEqual(errs, [], f"K3s golden corpus validation errors: {errs}")

    def test_compare_transcript_strict_and_fail_closed(self) -> None:
        base_step = {
            "id": "create-literal",
            "kind": "kubectl",
            "compare": "full",
            "cmd": ["create", "configmap", "cm1"],
            "status": "pass",
            "rc": 0,
            "stdout": {"kind": "ConfigMap", "data": {"a": "1"}},
            "stderr": "",
            "checks": [{"check": "ok", "ok": True}],
        }
        exp_doc = {"steps": [base_step]}
        act_same = {"steps": [dict(base_step)]}
        res_ok = rcg.compare_transcript_against_k3s("crud", "1.37", exp_doc, act_same)
        self.assertEqual(res_ok.status, "PASS")
        self.assertEqual(res_ok.strict_identical_steps, 1)
        self.assertEqual(res_ok.unexpected_diff_steps, 0)

        # Unexpected data diff must fail closed!
        bad_step = dict(base_step, stdout={"kind": "ConfigMap", "data": {"a": "WRONG"}})
        res_bad = rcg.compare_transcript_against_k3s("crud", "1.37", exp_doc, {"steps": [bad_step]})
        self.assertEqual(res_bad.status, "FAIL")
        self.assertEqual(res_bad.unexpected_diff_steps, 1)

        # RC mismatch on an allowlisted step must STILL fail closed!
        rc_step_exp = {
            "id": "validate-strict",
            "kind": "kubectl",
            "compare": "full",
            "cmd": ["create", "-f", "-"],
            "status": "pass",
            "rc": 1,
            "stdout": "",
            "stderr": "Error from server (BadRequest): strict\n",
            "checks": [{"check": "err", "ok": True}],
        }
        rc_step_act = dict(rc_step_exp, rc=0)
        res_rc = rcg.compare_transcript_against_k3s("crud", "1.37", {"steps": [rc_step_exp]}, {"steps": [rc_step_act]})
        self.assertEqual(res_rc.status, "FAIL")
        self.assertEqual(res_rc.unexpected_diff_steps, 1)

        # Unexpected skip (without `profile lacks:` when golden passed) must fail closed!
        skip_step = dict(base_step, status="skip", reason="unexpected")
        res_skip = rcg.compare_transcript_against_k3s("crud", "1.37", exp_doc, {"steps": [skip_step]})
        self.assertEqual(res_skip.status, "FAIL")
        self.assertEqual(res_skip.unexpected_diff_steps, 1)

    def test_table_uid_bijection_enforced(self) -> None:
        exp_doc = {
            "steps": [
                {
                    "id": "as-pom-list",
                    "kind": "http",
                    "compare": "full",
                    "cmd": ["GET", "/cms"],
                    "status": "pass",
                    "rc": 0,
                    "stdout": {"items": [{"uid": "<uid:5>"}, {"uid": "<uid:7>"}]},
                    "stderr": "",
                    "checks": [],
                },
                {
                    "id": "as-pom",
                    "kind": "http",
                    "compare": "full",
                    "cmd": ["GET", "/cm1"],
                    "status": "pass",
                    "rc": 0,
                    "stdout": {"uid": "<uid:5>"},
                    "stderr": "",
                    "checks": [],
                },
            ]
        }
        # Consistent bijection (<uid:5> -> <uid:4>, <uid:7> -> <uid:6>) passes.
        act_consistent = {
            "steps": [
                {**exp_doc["steps"][0], "stdout": {"items": [{"uid": "<uid:4>"}, {"uid": "<uid:6>"}]}},
                {**exp_doc["steps"][1], "stdout": {"uid": "<uid:4>"}},
            ]
        }
        res_ok = rcg.compare_transcript_against_k3s("table-and-negotiation", "1.37", exp_doc, act_consistent)
        self.assertEqual(res_ok.status, "PASS")
        self.assertEqual(res_ok.unexpected_diff_steps, 0)

        # Broken bijection (<uid:5> maps to both <uid:4> and <uid:9>) must FAIL CLOSED!
        act_inconsistent = {
            "steps": [
                {**exp_doc["steps"][0], "stdout": {"items": [{"uid": "<uid:4>"}, {"uid": "<uid:6>"}]}},
                {**exp_doc["steps"][1], "stdout": {"uid": "<uid:9>"}},
            ]
        }
        res_bad = rcg.compare_transcript_against_k3s("table-and-negotiation", "1.37", exp_doc, act_inconsistent)
        self.assertEqual(res_bad.status, "FAIL")
        self.assertGreater(res_bad.unexpected_diff_steps, 0)

    def test_cli_end_to_end_with_fake_runner_and_json_report(self) -> None:
        with tempfile.TemporaryDirectory(prefix="rk-core-green-ut-") as td:
            td_path = Path(td)
            fake_bin = td_path / "fake_harness"
            fake_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            fake_bin.chmod(fake_bin.stat().st_mode | stat.S_IXUSR)

            fake_runner = td_path / "fake_group.sh"
            fake_runner.write_text(
                "#!/usr/bin/env bash\n"
                "set -euo pipefail\n"
                'if [[ -z "${RK_APISERVER_HARNESS_BIN:-}" ]]; then echo "missing bin" >&2; exit 2; fi\n'
                'echo "==> [test-kubectl-crud] summary: 42 passed, 0 failed (0.12s) '
                '[1.36=v1.36.7, 1.37=v1.37.3, 1.38=v1.38.0-beta.0]"\n',
                encoding="utf-8",
            )
            fake_runner.chmod(fake_runner.stat().st_mode | stat.S_IXUSR)

            report_path = td_path / "report.json"
            orig_root = rcg.REPO_ROOT
            orig_groups = rcg.CORE_GROUPS
            orig_by_name = rcg.CORE_GROUPS_BY_NAME
            try:
                fake_spec = rcg.GroupSpec("crud", "fake_group.sh", "test-kubectl-crud", "apiserver")
                rcg.REPO_ROOT = td_path
                rcg.CORE_GROUPS = (fake_spec,)
                rcg.CORE_GROUPS_BY_NAME = {"crud": fake_spec}
                rc = rcg.main(
                    [
                        "--groups",
                        "crud",
                        "--harness-bin",
                        str(fake_bin),
                        "--skip-golden-diff",
                        "--json-report",
                        str(report_path),
                    ]
                )
            finally:
                rcg.REPO_ROOT = orig_root
                rcg.CORE_GROUPS = orig_groups
                rcg.CORE_GROUPS_BY_NAME = orig_by_name

            self.assertEqual(rc, 0)
            self.assertTrue(report_path.is_file())
            doc = json.loads(report_path.read_text(encoding="utf-8"))
            self.assertEqual(doc["overall"], "PASS")
            self.assertEqual(doc["total_passed_cases"], 42)
            self.assertEqual(doc["groups_passed"], 1)

    def test_run_sh_help_under_pythonoptimize(self) -> None:
        env = dict(os.environ)
        env["PYTHONOPTIMIZE"] = "1"
        cp = subprocess.run(
            [str(TOOL_DIR / "run.sh"), "--help"],
            env=env,
            capture_output=True,
            text=True,
            timeout=15,
        )
        self.assertEqual(cp.returncode, 0, cp.stderr)
        self.assertIn("--groups", cp.stdout)
        self.assertIn("--json-report", cp.stdout)


if __name__ == "__main__":
    unittest.main()
