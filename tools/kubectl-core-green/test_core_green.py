#!/usr/bin/env python3
"""Offline unit tests for tools/kubectl-core-green/run_core_green.py.

Runs fast (< 2s), requires zero Rust compilation and zero network access,
and is exercised under both normal Python and `PYTHONOPTIMIZE=1` in
`scripts/ci-tier1.sh`.
"""

from __future__ import annotations

import ast
import copy
import json
import os
import signal
import stat
import subprocess
import sys
import tempfile
import time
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


def _make_transcript(
    group: str,
    slot: str,
    steps: list[dict],
    *,
    profile: str | None = None,
) -> dict:
    doc: dict = {
        "group": group,
        "client": {
            "tool": "kubectl",
            "slot": slot,
            "version": FAKE_VERSIONS["kubectl"][slot]["version"],
        },
        "steps": steps,
    }
    if profile is not None:
        doc["profile"] = profile
    return doc


def _per_slot_pass_lines(slots: list[str], *, space_style: bool = False) -> str:
    lines: list[str] = []
    for s in slots:
        ver = FAKE_VERSIONS["kubectl"][s]["version"]
        if space_style:
            lines.append(f"  [PASS] kubectl {s} ({ver}) :: case-1 — ok")
        else:
            lines.append(f"  [PASS] kubectl-{s} ({ver}) case-1 [12ms]")
    return "\n".join(lines) + "\n"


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

    def test_parse_slots_arg_and_strict_milestone_triplet(self) -> None:
        self.assertEqual(rcg.parse_slots_arg(None, FAKE_VERSIONS), ["1.36", "1.37", "1.38"])
        self.assertEqual(rcg.parse_slots_arg("", FAKE_VERSIONS), ["1.36", "1.37", "1.38"])
        self.assertEqual(rcg.parse_slots_arg("1.37,1.36,1.37", FAKE_VERSIONS), ["1.37", "1.36"])
        with self.assertRaises(ValueError):
            rcg.parse_slots_arg("1.35", FAKE_VERSIONS)

        # P1-4: Missing any of 1.36/1.37/1.38 in versions.json MUST fail closed in default milestone mode.
        missing_138 = {"kubectl": {"1.36": {"version": "v1.36.7"}, "1.37": {"version": "v1.37.3"}}}
        with self.assertRaises(ValueError):
            rcg.parse_slots_arg(None, missing_138)

    def test_inherited_kubectl_slots_env_is_ignored(self) -> None:
        # P1-4: Inherited KUBECTL_SLOTS from parent environment must NOT narrow the milestone matrix.
        prev = os.environ.get("KUBECTL_SLOTS")
        os.environ["KUBECTL_SLOTS"] = "1.36"
        try:
            args = rcg.build_arg_parser().parse_args([])
            self.assertIsNone(args.kubectl)
            self.assertEqual(rcg.parse_slots_arg(args.kubectl, FAKE_VERSIONS), ["1.36", "1.37", "1.38"])
        finally:
            if prev is None:
                os.environ.pop("KUBECTL_SLOTS", None)
            else:
                os.environ["KUBECTL_SLOTS"] = prev

    def test_parse_group_summary_all_real_formats_with_per_slot_evidence(self) -> None:
        all_slots = ["1.36", "1.37", "1.38"]
        samples = [
            (
                "discovery",
                _per_slot_pass_lines(all_slots, space_style=False)
                + "==> [test-kubectl-discovery] summary: 36 passed, 0 failed (10.88s) "
                "[1.36=v1.36.7, 1.37=v1.37.3, 1.38=v1.38.0-beta.0]\n",
                36,
            ),
            (
                "apply-client",
                _per_slot_pass_lines(all_slots, space_style=False)
                + "==> [test-kubectl-apply-client] summary: 99 passed, 0 failed (20.03s) "
                "[1.36=v1.36.7, 1.37=v1.37.3, 1.38=v1.38.0-beta.0; kustomize=v5.8.3]\n",
                99,
            ),
            (
                "port-forward-proxy",
                _per_slot_pass_lines(all_slots, space_style=True)
                + "==> [test-kubectl-port-forward-proxy] summary: 48 passed, 0 failed (13.92s) "
                "[1.36=v1.36.7, 1.37=v1.37.3, 1.38=v1.38.0-beta.0] [upgrades: spdy/3.1, websocket]\n",
                48,
            ),
        ]
        for group_name, out, expected_pass in samples:
            group = rcg.CORE_GROUPS_BY_NAME[group_name]
            summary, errs = rcg.parse_group_summary(group, out, all_slots, FAKE_VERSIONS)
            self.assertIsNotNone(summary)
            self.assertEqual(errs, [], f"{group_name}: unexpected errors {errs}")
            if summary is not None:
                self.assertEqual(summary.passed, expected_pass)
                self.assertEqual(summary.failed, 0)
                self.assertEqual(summary.per_slot_passed, {"1.36": 1, "1.37": 1, "1.38": 1})

    def test_parse_group_summary_fails_closed_without_per_slot_evidence(self) -> None:
        crud = rcg.CORE_GROUPS_BY_NAME["crud"]
        all_slots = ["1.36", "1.37", "1.38"]

        # P1-5: "1 passed" listing 3 versions with only 1 slot having passes MUST FAIL closed!
        one_slot_only = (
            "  [PASS] kubectl-1.36 (v1.36.7) create-cm [5ms]\n"
            "==> [test-kubectl-crud] summary: 1 passed, 0 failed (0.50s) "
            "[1.36=v1.36.7, 1.37=v1.37.3, 1.38=v1.38.0-beta.0]\n"
        )
        _s, errs = rcg.parse_group_summary(crud, one_slot_only, all_slots, FAKE_VERSIONS)
        self.assertTrue(any("1.37" in e and "0 verified passing" in e for e in errs), errs)
        self.assertTrue(any("1.38" in e and "0 verified passing" in e for e in errs), errs)

        # P1-5: Even with aggregate "3 passed", if all 3 are for 1.36 and 0 for 1.37/1.38, MUST FAIL closed!
        three_on_one_slot = (
            "  [PASS] kubectl-1.36 (v1.36.7) c1 [5ms]\n"
            "  [PASS] kubectl-1.36 (v1.36.7) c2 [5ms]\n"
            "  [PASS] kubectl-1.36 (v1.36.7) c3 [5ms]\n"
            "==> [test-kubectl-crud] summary: 3 passed, 0 failed (0.50s) "
            "[1.36=v1.36.7, 1.37=v1.37.3, 1.38=v1.38.0-beta.0]\n"
        )
        _s, errs = rcg.parse_group_summary(crud, three_on_one_slot, all_slots, FAKE_VERSIONS)
        self.assertTrue(any("1.37" in e and "0 verified passing" in e for e in errs), errs)
        self.assertTrue(any("1.38" in e and "0 verified passing" in e for e in errs), errs)

        # Missing summary
        summary, errs = rcg.parse_group_summary(crud, "no summary here\n", ["1.36"], FAKE_VERSIONS)
        self.assertIsNone(summary)
        self.assertTrue(errs)
        # Zero passed cases
        zero_line = "==> [test-kubectl-crud] summary: 0 passed, 0 failed (1.0s) [1.36=v1.36.7]"
        _s, errs = rcg.parse_group_summary(crud, zero_line, ["1.36"], FAKE_VERSIONS)
        self.assertTrue(any("must be > 0" in e for e in errs))
        # Missing slot
        partial_line = (
            "  [PASS] kubectl-1.36 (v1.36.7) c1 [5ms]\n"
            "==> [test-kubectl-crud] summary: 10 passed, 0 failed (1.0s) [1.36=v1.36.7]"
        )
        _s, errs = rcg.parse_group_summary(crud, partial_line, ["1.36", "1.37"], FAKE_VERSIONS)
        self.assertTrue(any("missing required kubectl slot 1.37" in e for e in errs))
        # Non-zero failures
        fail_line = (
            "  [PASS] kubectl-1.36 (v1.36.7) c1 [5ms]\n"
            "==> [test-kubectl-crud] summary: 10 passed, 2 failed (1.0s) [1.36=v1.36.7]"
        )
        _s, errs = rcg.parse_group_summary(crud, fail_line, ["1.36"], FAKE_VERSIONS)
        self.assertTrue(any("2 failed" in e for e in errs))

    def test_k3s_golden_corpus_present_for_all_12_x_3(self) -> None:
        errs = rcg.validate_k3s_golden_corpus(
            rcg.DEFAULT_K3S_GOLDEN_DIR,
            list(rcg.CORE_GROUPS),
            ["1.36", "1.37", "1.38"],
            FAKE_VERSIONS,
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
        exp_doc = _make_transcript("crud", "1.37", [base_step], profile="full-cluster")
        act_same = _make_transcript("crud", "1.37", [dict(base_step)], profile="control-plane")
        res_ok = rcg.compare_transcript_against_k3s("crud", "1.37", exp_doc, act_same)
        self.assertEqual(res_ok.status, "PASS")
        self.assertEqual(res_ok.strict_identical_steps, 1)
        self.assertEqual(res_ok.unexpected_diff_steps, 0)

        # Unexpected data diff must fail closed!
        bad_step = dict(base_step, stdout={"kind": "ConfigMap", "data": {"a": "WRONG"}})
        res_bad = rcg.compare_transcript_against_k3s(
            "crud", "1.37", exp_doc, _make_transcript("crud", "1.37", [bad_step], profile="control-plane")
        )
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
        res_rc = rcg.compare_transcript_against_k3s(
            "crud",
            "1.37",
            _make_transcript("crud", "1.37", [rc_step_exp], profile="full-cluster"),
            _make_transcript("crud", "1.37", [rc_step_act], profile="control-plane"),
        )
        self.assertEqual(res_rc.status, "FAIL")
        self.assertEqual(res_rc.unexpected_diff_steps, 1)

    def test_p1_2_discovery_crd_create_failure_and_projected_checks_fail_closed(self) -> None:
        # P1-2: Mutating real discovery `crd-create` to rc=1 / status=fail MUST IMMEDIATELY fail!
        golden_path = rcg.DEFAULT_K3S_GOLDEN_DIR / "discovery" / "kubectl-1.37.json"
        exp_doc = json.loads(golden_path.read_text(encoding="utf-8"))
        act_doc = copy.deepcopy(exp_doc)
        act_doc["profile"] = "apiserver"
        mutated = False
        for step in act_doc["steps"]:
            if step["id"] == "crd-create":
                step["status"] = "fail"
                step["rc"] = 1
                step["checks"] = [{"check": "exit code == 0", "ok": False}]
                mutated = True
                break
        self.assertTrue(mutated, "expected crd-create in real discovery golden")
        res = rcg.compare_transcript_against_k3s("discovery", "1.37", exp_doc, act_doc, profile="apiserver")
        self.assertEqual(res.status, "FAIL")
        self.assertTrue(any("crd-create" in d for d in res.unexpected_diffs), res.unexpected_diffs)

        # Mutating a projected discovery step (`api-resources-core`) to rc=1 / status=fail MUST ALSO fail!
        act_doc2 = copy.deepcopy(exp_doc)
        act_doc2["profile"] = "apiserver"
        for step in act_doc2["steps"]:
            if step["id"] == "api-resources-core":
                step["status"] = "fail"
                step["rc"] = 1
                break
        res2 = rcg.compare_transcript_against_k3s("discovery", "1.37", exp_doc, act_doc2, profile="apiserver")
        self.assertEqual(res2.status, "FAIL")
        self.assertTrue(any("api-resources-core" in d for d in res2.unexpected_diffs), res2.unexpected_diffs)

        # Discovery subprocess exit code validation must reject rc=2, unexplained rc=1, and unexpected failing steps.
        with tempfile.TemporaryDirectory(prefix="rk-core-green-disc-") as td:
            missing_summary = Path(td) / "summary.json"
            pass_res = rcg.GoldenGroupResult("discovery", "1.37", "PASS", 38, 38, 29, 0, 0, 9, 0)
            self.assertTrue(
                rcg._validate_discovery_exit_code(2, "boom", ["1.37"], {}, {}, missing_summary)
            )
            valid_pass_summary = Path(td) / "summary_pass.json"
            valid_pass_summary.write_text(
                json.dumps(
                    {
                        "results": [
                            {
                                "group": "discovery",
                                "client": "kubectl-1.37",
                                "version": FAKE_VERSIONS["kubectl"]["1.37"]["version"],
                                "status": "PASS",
                                "pass": len(exp_doc["steps"]),
                                "fail": 0,
                                "skip": 0,
                            }
                        ],
                        "overall": "PASS",
                    }
                ),
                encoding="utf-8",
            )
            self.assertTrue(
                rcg._validate_discovery_exit_code(
                    1, "unexplained", ["1.37"], {"1.37": exp_doc}, {"1.37": pass_res}, valid_pass_summary
                )
            )
            # rc=1 with failing crd-create MUST fail exit code validation even if passed artificially.
            crd_fail_doc = copy.deepcopy(act_doc)
            crd_fail_doc["status"] = "FAIL"
            crd_fail_doc["counts"] = {"pass": len(crd_fail_doc["steps"]) - 1, "fail": 1, "skip": 0}
            crd_fail_summary = Path(td) / "summary_crd_fail.json"
            crd_fail_summary.write_text(
                json.dumps(
                    {
                        "results": [
                            {
                                "group": "discovery",
                                "client": "kubectl-1.37",
                                "version": FAKE_VERSIONS["kubectl"]["1.37"]["version"],
                                "status": "FAIL",
                                "pass": len(crd_fail_doc["steps"]) - 1,
                                "fail": 1,
                                "skip": 0,
                            }
                        ],
                        "overall": "FAIL",
                    }
                ),
                encoding="utf-8",
            )
            self.assertTrue(
                rcg._validate_discovery_exit_code(
                    1, "crd fail", ["1.37"], {"1.37": crd_fail_doc}, {"1.37": pass_res}, crd_fail_summary
                )
            )

    def test_p1_2_r3_discovery_exit_code_requires_finalized_summary_and_exact_rc(self) -> None:
        all_slots = ["1.36", "1.37", "1.38"]

        def _build_fixture(*, with_unserved_ga_fail: bool) -> tuple[dict[str, dict], dict[str, rcg.GoldenGroupResult], dict]:
            slot_docs: dict[str, dict] = {}
            slot_results: dict[str, rcg.GoldenGroupResult] = {}
            summary_results: list[dict] = []
            for slot in all_slots:
                doc = json.loads(
                    (rcg.DEFAULT_K3S_GOLDEN_DIR / "discovery" / f"kubectl-{slot}.json").read_text(encoding="utf-8")
                )
                doc["profile"] = "apiserver"
                fail_count = 0
                if with_unserved_ga_fail:
                    for step in doc["steps"]:
                        if step["id"] == "explain-api-version":
                            step["status"] = "fail"
                            step["rc"] = 1
                            fail_count += 1
                            break
                pass_count = len(doc["steps"]) - fail_count
                slot_status = "FAIL" if fail_count > 0 else "PASS"
                doc["status"] = slot_status
                doc["counts"] = {"pass": pass_count, "fail": fail_count, "skip": 0}
                slot_docs[slot] = doc
                slot_results[slot] = rcg.GoldenGroupResult(
                    "discovery", slot, "PASS", len(doc["steps"]), len(doc["steps"]), pass_count, 0, 0, 9, 0
                )
                summary_results.append(
                    {
                        "group": "discovery",
                        "graph_node": "test-kubectl-discovery",
                        "client": f"kubectl-{slot}",
                        "version": FAKE_VERSIONS["kubectl"][slot]["version"],
                        "status": slot_status,
                        "pass": pass_count,
                        "fail": fail_count,
                        "skip": 0,
                        "seconds": 1.2,
                    }
                )
            summary = {
                "harness": "kubectl-skew-harness/1",
                "profile": "apiserver",
                "results": summary_results,
                "overall": "FAIL" if with_unserved_ga_fail else "PASS",
            }
            return slot_docs, slot_results, summary

        with tempfile.TemporaryDirectory(prefix="rk-core-green-disc-r3-") as td:
            td_path = Path(td)
            fail_docs, fail_results, fail_summary = _build_fixture(with_unserved_ga_fail=True)
            pass_docs, pass_results, pass_summary = _build_fixture(with_unserved_ga_fail=False)

            # (a) Missing or truncated/incomplete summary.json with rc == 1 MUST FAIL closed.
            missing_path = td_path / "missing-summary.json"
            errs_missing = rcg._validate_discovery_exit_code(
                1, "crash during finalization", all_slots, fail_docs, fail_results, missing_path
            )
            self.assertTrue(errs_missing, "missing summary.json with rc=1 must fail closed")

            truncated_path = td_path / "truncated-summary.json"
            truncated_path.write_text('{"results": [{"group": "discovery"', encoding="utf-8")
            errs_trunc = rcg._validate_discovery_exit_code(
                1, "oserror mid-write", all_slots, fail_docs, fail_results, truncated_path
            )
            self.assertTrue(errs_trunc, "truncated summary.json with rc=1 must fail closed")

            incomplete_summary = copy.deepcopy(fail_summary)
            incomplete_summary["results"] = incomplete_summary["results"][:2]
            incomplete_path = td_path / "incomplete-summary.json"
            incomplete_path.write_text(json.dumps(incomplete_summary), encoding="utf-8")
            errs_incomplete = rcg._validate_discovery_exit_code(
                1, "partial summary", all_slots, fail_docs, fail_results, incomplete_path
            )
            self.assertTrue(errs_incomplete, "incomplete summary.json (2/3 slots) with rc=1 must fail closed")

            # (b) rc == 0 with an expected failing discovery step MUST FAIL closed.
            fail_summary_path = td_path / "valid-fail-summary.json"
            fail_summary_path.write_text(json.dumps(fail_summary), encoding="utf-8")
            errs_rc0_on_fail = rcg._validate_discovery_exit_code(
                0, "", all_slots, fail_docs, fail_results, fail_summary_path
            )
            self.assertTrue(errs_rc0_on_fail, "rc=0 with expected failing discovery step must fail closed")

            # Even if summary.json falsely claims PASS while transcript has failing step, MUST FAIL closed.
            lying_summary_path = td_path / "lying-summary.json"
            lying_summary_path.write_text(json.dumps(pass_summary), encoding="utf-8")
            errs_lying = rcg._validate_discovery_exit_code(
                0, "", all_slots, fail_docs, fail_results, lying_summary_path
            )
            self.assertTrue(errs_lying, "summary.json disagreeing with transcript failing step must fail closed")

            # (c) rc == 1 with complete valid summary.json agreeing with expected unserved-GA failure PASSES.
            errs_valid_fail = rcg._validate_discovery_exit_code(
                1, "", all_slots, fail_docs, fail_results, fail_summary_path
            )
            self.assertEqual(errs_valid_fail, [], f"expected rc=1 with valid unserved-GA summary to pass: {errs_valid_fail}")

            # (d) rc == 0 with complete valid summary.json where all 3 slots passed PASSES.
            pass_summary_path = td_path / "valid-pass-summary.json"
            pass_summary_path.write_text(json.dumps(pass_summary), encoding="utf-8")
            errs_valid_pass = rcg._validate_discovery_exit_code(
                0, "", all_slots, pass_docs, pass_results, pass_summary_path
            )
            self.assertEqual(errs_valid_pass, [], f"expected rc=0 with all-pass summary to pass: {errs_valid_pass}")

            # Also verify rc == 1 when all slots passed cleanly in summary.json FAILS closed.
            errs_rc1_on_pass = rcg._validate_discovery_exit_code(
                1, "unexpected fail", all_slots, pass_docs, pass_results, pass_summary_path
            )
            self.assertTrue(errs_rc1_on_pass, "rc=1 when all slots passed cleanly must fail closed")

    def test_p1_3_frozen_skip_allowlist_rejects_non_allowlisted_crud_skip(self) -> None:
        # P1-3: Mutating real CRUD `gc-dependent-collected` to a `profile lacks: nodes` skip MUST FAIL!
        golden_path = rcg.DEFAULT_K3S_GOLDEN_DIR / "crud" / "kubectl-1.37.json"
        exp_doc = json.loads(golden_path.read_text(encoding="utf-8"))
        act_doc = copy.deepcopy(exp_doc)
        act_doc["profile"] = "control-plane"
        mutated = False
        for step in act_doc["steps"]:
            if step["id"] == "gc-dependent-collected":
                step["status"] = "skip"
                step["reason"] = "profile lacks: nodes"
                mutated = True
                break
        self.assertTrue(mutated, "expected gc-dependent-collected in real crud golden")
        res = rcg.compare_transcript_against_k3s("crud", "1.37", exp_doc, act_doc, profile="control-plane")
        self.assertEqual(res.status, "FAIL")
        self.assertTrue(
            any("gc-dependent-collected" in d and "frozen allowlist" in d for d in res.unexpected_diffs),
            res.unexpected_diffs,
        )

        # Unexpected skip reason on an allowlisted step MUST ALSO FAIL!
        act_bad_reason = copy.deepcopy(exp_doc)
        act_bad_reason["profile"] = "control-plane"
        for step in act_bad_reason["steps"]:
            if step["id"] == "grace-pod-create":
                step["status"] = "skip"
                step["reason"] = "profile lacks: controllers, nodes"
                break
        res_reason = rcg.compare_transcript_against_k3s("crud", "1.37", exp_doc, act_bad_reason, profile="control-plane")
        self.assertEqual(res_reason.status, "FAIL")
        self.assertTrue(any("grace-pod-create" in d and "unexpected skip reason" in d for d in res_reason.unexpected_diffs))

        # P2-1: Leading/trailing whitespace in a skip reason MUST fail strict exact-match validation.
        for padded_reason in (
            " profile lacks: nodes",
            "profile lacks: nodes ",
            " profile lacks: nodes ",
            "profile lacks: nodes\n",
        ):
            act_ws = copy.deepcopy(exp_doc)
            act_ws["profile"] = "control-plane"
            for step in act_ws["steps"]:
                if step["id"] == "grace-pod-create":
                    step["status"] = "skip"
                    step["reason"] = padded_reason
                    break
            res_ws = rcg.compare_transcript_against_k3s("crud", "1.37", exp_doc, act_ws, profile="control-plane")
            self.assertEqual(res_ws.status, "FAIL", f"padded skip reason {padded_reason!r} must fail")
            self.assertTrue(
                any("grace-pod-create" in d and "unexpected skip reason" in d for d in res_ws.unexpected_diffs),
                res_ws.unexpected_diffs,
            )

        # Legitimate frozen allowlisted skip (`grace-pod-create` with `profile lacks: nodes`) PASSES!
        act_ok = copy.deepcopy(exp_doc)
        act_ok["profile"] = "control-plane"
        for step in act_ok["steps"]:
            if step["id"] == "grace-pod-create":
                step["status"] = "skip"
                step["reason"] = "profile lacks: nodes"
                break
        res_ok = rcg.compare_transcript_against_k3s("crud", "1.37", exp_doc, act_ok, profile="control-plane")
        self.assertEqual(res_ok.status, "PASS", res_ok.unexpected_diffs)
        self.assertEqual(res_ok.skipped_profile_steps, 1)

    def test_p1_6_strict_generation_validation_on_rollout_steps(self) -> None:
        # P1-6: Removing `generation` from real `undo-image` MUST IMMEDIATELY FAIL!
        golden_path = rcg.DEFAULT_K3S_GOLDEN_DIR / "rollout-scale-events" / "kubectl-1.37.json"
        exp_doc = json.loads(golden_path.read_text(encoding="utf-8"))

        act_missing = copy.deepcopy(exp_doc)
        act_missing["profile"] = "control-plane"
        for step in act_missing["steps"]:
            if step["id"] == "undo-image":
                del step["stdout"]["metadata"]["generation"]
                break
        res_missing = rcg.compare_transcript_against_k3s(
            "rollout-scale-events", "1.37", exp_doc, act_missing, profile="control-plane"
        )
        self.assertEqual(res_missing.status, "FAIL")
        self.assertTrue(any("undo-image" in d and "generation" in d for d in res_missing.unexpected_diffs))

        # Non-positive or non-int generation MUST FAIL!
        for bad_val in (0, -2, "6", True, None):
            act_bad = copy.deepcopy(exp_doc)
            act_bad["profile"] = "control-plane"
            for step in act_bad["steps"]:
                if step["id"] == "undo-image":
                    step["stdout"]["metadata"]["generation"] = bad_val
                    break
            res_bad = rcg.compare_transcript_against_k3s(
                "rollout-scale-events", "1.37", exp_doc, act_bad, profile="control-plane"
            )
            self.assertEqual(res_bad.status, "FAIL", f"generation={bad_val!r} should fail")

        # Non-monotonic restart-annotation generation (<= undo-image) MUST FAIL!
        act_non_mono = copy.deepcopy(exp_doc)
        act_non_mono["profile"] = "control-plane"
        for step in act_non_mono["steps"]:
            if step["id"] == "undo-image":
                step["stdout"]["metadata"]["generation"] = 9
            elif step["id"] == "restart-annotation":
                step["stdout"]["metadata"]["generation"] = 9
        res_mono = rcg.compare_transcript_against_k3s(
            "rollout-scale-events", "1.37", exp_doc, act_non_mono, profile="control-plane"
        )
        self.assertEqual(res_mono.status, "FAIL")
        self.assertTrue(any("non-monotonic" in d for d in res_mono.unexpected_diffs), res_mono.unexpected_diffs)

        # Valid positive monotonic generation (9 -> 11 vs golden 6 -> 7) MUST PASS!
        act_good = copy.deepcopy(exp_doc)
        act_good["profile"] = "control-plane"
        for step in act_good["steps"]:
            if step["id"] == "undo-image":
                step["stdout"]["metadata"]["generation"] = 9
            elif step["id"] == "restart-annotation":
                step["stdout"]["metadata"]["generation"] = 11
        res_good = rcg.compare_transcript_against_k3s(
            "rollout-scale-events", "1.37", exp_doc, act_good, profile="control-plane"
        )
        self.assertEqual(res_good.status, "PASS", res_good.unexpected_diffs)

    def test_p2_rejects_cross_slot_transcript_and_duplicate_step_ids(self) -> None:
        exp_136 = json.loads((rcg.DEFAULT_K3S_GOLDEN_DIR / "crud" / "kubectl-1.36.json").read_text(encoding="utf-8"))
        act_137 = json.loads((rcg.DEFAULT_K3S_GOLDEN_DIR / "crud" / "kubectl-1.37.json").read_text(encoding="utf-8"))
        act_137["profile"] = "control-plane"

        # Cross-slot transcript (1.37 compared against 1.36 golden) MUST FAIL!
        res_cross = rcg.compare_transcript_against_k3s(
            "crud", "1.36", exp_136, act_137, expected_version="v1.36.7", profile="control-plane"
        )
        self.assertEqual(res_cross.status, "FAIL")
        self.assertTrue(any("client.slot mismatch" in d for d in res_cross.unexpected_diffs), res_cross.unexpected_diffs)

        # Duplicate step IDs inside transcript MUST FAIL!
        act_dup = copy.deepcopy(exp_136)
        act_dup["profile"] = "control-plane"
        act_dup["steps"].append(copy.deepcopy(act_dup["steps"][0]))
        res_dup = rcg.compare_transcript_against_k3s(
            "crud", "1.36", exp_136, act_dup, expected_version="v1.36.7", profile="control-plane"
        )
        self.assertEqual(res_dup.status, "FAIL")
        self.assertTrue(any("duplicate step id" in d for d in res_dup.unexpected_diffs), res_dup.unexpected_diffs)

    def test_table_uid_bijection_enforced(self) -> None:
        steps_exp = [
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
        exp_doc = _make_transcript("table-and-negotiation", "1.37", steps_exp, profile="full-cluster")
        # Consistent bijection (<uid:5> -> <uid:4>, <uid:7> -> <uid:6>) passes.
        act_consistent = _make_transcript(
            "table-and-negotiation",
            "1.37",
            [
                {**steps_exp[0], "stdout": {"items": [{"uid": "<uid:4>"}, {"uid": "<uid:6>"}]}},
                {**steps_exp[1], "stdout": {"uid": "<uid:4>"}},
            ],
            profile="apiserver",
        )
        res_ok = rcg.compare_transcript_against_k3s("table-and-negotiation", "1.37", exp_doc, act_consistent)
        self.assertEqual(res_ok.status, "PASS", res_ok.unexpected_diffs)
        self.assertEqual(res_ok.unexpected_diff_steps, 0)

        # Broken bijection (<uid:5> maps to both <uid:4> and <uid:9>) must FAIL CLOSED!
        act_inconsistent = _make_transcript(
            "table-and-negotiation",
            "1.37",
            [
                {**steps_exp[0], "stdout": {"items": [{"uid": "<uid:4>"}, {"uid": "<uid:6>"}]}},
                {**steps_exp[1], "stdout": {"uid": "<uid:9>"}},
            ],
            profile="apiserver",
        )
        res_bad = rcg.compare_transcript_against_k3s("table-and-negotiation", "1.37", exp_doc, act_inconsistent)
        self.assertEqual(res_bad.status, "FAIL")
        self.assertGreater(res_bad.unexpected_diff_steps, 0)

    def test_p2_live_harness_bad_ready_terminates_without_hanging(self) -> None:
        with tempfile.TemporaryDirectory(prefix="rk-core-green-ready-") as td:
            td_path = Path(td)
            fake_harness = td_path / "bad_ready_harness"
            # The reader can terminate us as soon as stdout becomes readable.
            # Publish the diagnostic first and never fork a child during teardown.
            fake_harness.write_text(
                "#!/bin/sh\n"
                'echo "startup diagnostic" >&2\n'
                'echo "NOT_READY_LINE"\n'
                "exec sleep 60\n",
                encoding="utf-8",
            )
            fake_harness.chmod(fake_harness.stat().st_mode | stat.S_IXUSR)

            sup = rcg.SubreaperSupervisor()
            t0 = time.monotonic()
            try:
                with self.assertRaises(RuntimeError) as ctx:
                    with rcg._LiveHarness(fake_harness, td_path, sup, with_controllers=False, startup_timeout=5.0):
                        pass
                elapsed = time.monotonic() - t0
                self.assertLess(elapsed, 4.0, f"_LiveHarness hung on bad READY line ({elapsed:.2f}s)")
                self.assertIn("NOT_READY_LINE", str(ctx.exception))
                self.assertIn("startup diagnostic", str(ctx.exception))
            finally:
                rcg.reap_all_descendants()
                sup.close()

    def test_p2_per_group_timeout_terminates_wedged_runner(self) -> None:
        with tempfile.TemporaryDirectory(prefix="rk-core-green-timeout-") as td:
            td_path = Path(td)
            fake_bin = td_path / "fake_harness"
            fake_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            fake_bin.chmod(fake_bin.stat().st_mode | stat.S_IXUSR)

            wedged = td_path / "wedged_group.sh"
            wedged.write_text("#!/bin/sh\nsleep 30\n", encoding="utf-8")
            wedged.chmod(wedged.stat().st_mode | stat.S_IXUSR)

            sup = rcg.SubreaperSupervisor()
            t0 = time.monotonic()
            try:
                spec = rcg.GroupSpec("crud", "wedged_group.sh", "test-kubectl-crud", "control-plane")
                res, sig_rc = rcg.run_group_runner(
                    sup,
                    td_path,
                    spec,
                    fake_bin,
                    ["1.36"],
                    td_path,
                    FAKE_VERSIONS,
                    group_timeout=0.4,
                )
                elapsed = time.monotonic() - t0
                self.assertIsNone(sig_rc)
                self.assertIsNotNone(res)
                self.assertLess(elapsed, 4.0, f"timeout did not terminate promptly ({elapsed:.2f}s)")
                if res is not None:
                    self.assertEqual(res.status, "FAIL")
                    self.assertEqual(res.returncode, 124)
                    self.assertTrue(any("timed out" in e for e in res.errors), res.errors)
            finally:
                rcg.reap_all_descendants()
                sup.close()

    def test_p2_write_json_report_cleans_temp_file_on_error(self) -> None:
        with tempfile.TemporaryDirectory(prefix="rk-core-green-atomic-") as td:
            td_path = Path(td)
            report_path = td_path / "report.json"
            with self.assertRaises(TypeError):
                rcg.write_json_report(report_path, {"bad": object()})
            self.assertEqual(list(td_path.iterdir()), [], "temp file leaked after write_json_report failure")

    def test_cli_scoped_run_reports_scoped_not_milestone_pass_and_require_milestone_rejects(self) -> None:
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
                'echo "  [PASS] kubectl-1.36 (v1.36.7) c1 [1ms]"\n'
                'echo "  [PASS] kubectl-1.37 (v1.37.3) c1 [1ms]"\n'
                'echo "  [PASS] kubectl-1.38 (v1.38.0-beta.0) c1 [1ms]"\n'
                'echo "==> [test-kubectl-crud] summary: 42 passed, 0 failed (0.12s) '
                '[1.36=v1.36.7, 1.37=v1.37.3, 1.38=v1.38.0-beta.0]"\n',
                encoding="utf-8",
            )
            fake_runner.chmod(fake_runner.stat().st_mode | stat.S_IXUSR)

            # `--require-milestone` MUST reject filtered / skip-golden / single-slot invocations!
            self.assertEqual(rcg.main(["--require-milestone", "--groups", "crud"]), 2)
            self.assertEqual(rcg.main(["--require-milestone", "--kubectl", "1.36"]), 2)
            self.assertEqual(rcg.main(["--require-milestone", "--skip-golden-diff"]), 2)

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
            # P1-4: Filtered / skip-golden runs MUST report scope="scoped", milestone_complete=False,
            # and NEVER milestone "PASS"!
            self.assertEqual(doc["scope"], "scoped")
            self.assertIs(doc["milestone_complete"], False)
            self.assertEqual(doc["overall"], "SCOPED_PASS")
            self.assertNotEqual(doc["overall"], "PASS")
            self.assertEqual(doc["total_passed_cases"], 42)
            self.assertEqual(doc["groups_passed"], 1)

    def test_p2_late_cancellation_never_declares_pass(self) -> None:
        with tempfile.TemporaryDirectory(prefix="rk-core-green-sig-") as td:
            td_path = Path(td)
            fake_bin = td_path / "fake_harness"
            fake_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            fake_bin.chmod(fake_bin.stat().st_mode | stat.S_IXUSR)

            report_path = td_path / "report.json"
            orig_run_group = rcg.run_group_runner

            def fake_run_group(sup, *_args, **_kwargs):
                # Simulate SIGTERM arriving right as the final group finishes.
                sup.sig = signal.SIGTERM
                return (
                    rcg.GroupRunResult(
                        group="crud",
                        graph_node="test-kubectl-crud",
                        status="PASS",
                        returncode=0,
                        passed=3,
                        failed=0,
                        elapsed_seconds=0.1,
                        tested_versions={s: FAKE_VERSIONS["kubectl"][s]["version"] for s in ("1.36", "1.37", "1.38")},
                        per_slot_passed={"1.36": 1, "1.37": 1, "1.38": 1},
                    ),
                    None,
                )

            rcg.run_group_runner = fake_run_group  # type: ignore[assignment]
            try:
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
                rcg.run_group_runner = orig_run_group

            self.assertEqual(rc, 128 + signal.SIGTERM)
            self.assertFalse(report_path.exists())

    def test_p2_2_group_timeout_rejects_nan_and_inf(self) -> None:
        for bad_arg in ("nan", "NaN", "inf", "-inf", "0", "-5"):
            self.assertEqual(
                rcg.main([f"--group-timeout={bad_arg}"]),
                2,
                f"--group-timeout={bad_arg!r} must be rejected with exit code 2",
            )

        prev = os.environ.get("RK_CORE_GREEN_GROUP_TIMEOUT_S")
        try:
            for bad_env in ("nan", "inf", "-inf", "0", "-1"):
                os.environ["RK_CORE_GREEN_GROUP_TIMEOUT_S"] = bad_env
                self.assertEqual(
                    rcg.main([]),
                    2,
                    f"RK_CORE_GREEN_GROUP_TIMEOUT_S={bad_env!r} must be rejected with exit code 2",
                )
        finally:
            if prev is None:
                os.environ.pop("RK_CORE_GREEN_GROUP_TIMEOUT_S", None)
            else:
                os.environ["RK_CORE_GREEN_GROUP_TIMEOUT_S"] = prev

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
        self.assertIn("--require-milestone", cp.stdout)
        self.assertIn("--group-timeout", cp.stdout)
        self.assertIn("--jobs", cp.stdout)
        self.assertIn("--json-report", cp.stdout)

    def test_jobs_validation_and_parallel_canonical_order(self) -> None:
        for bad in ("0", "-1", "abc"):
            self.assertEqual(rcg.main([f"--jobs={bad}"]), 2, f"--jobs={bad!r} must fail with exit 2")

        prev_env = os.environ.get("RK_CORE_GREEN_JOBS")
        try:
            os.environ["RK_CORE_GREEN_JOBS"] = "0"
            self.assertEqual(rcg.main([]), 2)
        finally:
            if prev_env is None:
                os.environ.pop("RK_CORE_GREEN_JOBS", None)
            else:
                os.environ["RK_CORE_GREEN_JOBS"] = prev_env

        # Golden batch partitioning must cover every group exactly once with isolated profiles.
        api_groups = [g for g in rcg.CORE_GROUPS if not g.needs_controllers]
        ctrl_groups = [g for g in rcg.CORE_GROUPS if g.needs_controllers]
        batches = rcg._partition_golden_batches(api_groups, ctrl_groups, jobs=4)
        self.assertEqual(len(batches), 4)
        seen_names = [g.name for _ctrl, b in batches for g in b]
        self.assertEqual(sorted(seen_names), sorted(g.name for g in rcg.CORE_GROUPS))
        for with_ctrl, b in batches:
            self.assertTrue(all(g.needs_controllers is with_ctrl for g in b))

        # Parallel group execution runs concurrently and preserves canonical group order.
        with tempfile.TemporaryDirectory(prefix="rk-core-green-par-") as td:
            td_path = Path(td)
            fake_bin = td_path / "fake_harness"
            fake_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            fake_bin.chmod(fake_bin.stat().st_mode | stat.S_IXUSR)

            specs = []
            for name, node in (
                ("discovery", "test-kubectl-discovery"),
                ("watch", "test-kubectl-watch"),
                ("logs", "test-kubectl-logs"),
            ):
                script = td_path / f"{name}.sh"
                script.write_text(
                    "#!/usr/bin/env bash\n"
                    "set -euo pipefail\n"
                    "sleep 0.25\n"
                    'echo "  [PASS] kubectl-1.36 (v1.36.7) c1 [1ms]"\n'
                    'echo "  [PASS] kubectl-1.37 (v1.37.3) c1 [1ms]"\n'
                    'echo "  [PASS] kubectl-1.38 (v1.38.0-beta.0) c1 [1ms]"\n'
                    f'echo "==> [{node}] summary: 3 passed, 0 failed (0.25s) '
                    '[1.36=v1.36.7, 1.37=v1.37.3, 1.38=v1.38.0-beta.0]"\n',
                    encoding="utf-8",
                )
                script.chmod(script.stat().st_mode | stat.S_IXUSR)
                specs.append(rcg.GroupSpec(name, f"{name}.sh", node, "apiserver"))

            report_path = td_path / "report.json"
            orig_root = rcg.REPO_ROOT
            orig_groups = rcg.CORE_GROUPS
            orig_by_name = rcg.CORE_GROUPS_BY_NAME
            t0 = time.monotonic()
            try:
                rcg.REPO_ROOT = td_path
                rcg.CORE_GROUPS = tuple(specs)
                rcg.CORE_GROUPS_BY_NAME = {s.name: s for s in specs}
                rc = rcg.main(
                    [
                        "--groups",
                        "discovery,watch,logs",
                        "--jobs",
                        "3",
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
            elapsed = time.monotonic() - t0
            self.assertEqual(rc, 0)
            # 3 x 0.25s in parallel should finish well under serial 0.75s.
            self.assertLess(elapsed, 0.70, f"expected parallel speedup, took {elapsed:.2f}s")
            doc = json.loads(report_path.read_text(encoding="utf-8"))
            self.assertEqual([g["group"] for g in doc["groups"]], ["discovery", "watch", "logs"])


if __name__ == "__main__":
    unittest.main()
