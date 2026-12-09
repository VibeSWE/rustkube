#!/usr/bin/env python3
"""Fail-closed `status` (any unwaived FAIL blocks), supervisor waivers, and the separate
three-node-ha-leader-kills gate (supervisor ruling 2026-12-08). unittest asserts only."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

RC_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(RC_DIR))
import rc as rc_mod  # noqa: E402
from test_hooks import _make_rc_fixture  # noqa: E402
from test_status import RT_BINS, _record_all_but  # noqa: E402

REASON = "known harness flake F-034, server unaffected; rerun passed"


class TestFailClosed(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        self.rc, _ = _make_rc_fixture(Path(self._td.name))

    def tearDown(self) -> None:
        self._td.cleanup()

    def _fail(self, gate: str = "three-node-ha") -> str:
        rc_mod.record_gate_result(self.rc, gate, "FAIL", f"log/{gate}-fail", verified_binaries=RT_BINS)
        return rc_mod.rc_status(self.rc)["fails"][-1]["id"]

    def test_all_passes_qualify(self) -> None:
        _record_all_but(self.rc)
        st = rc_mod.rc_status(self.rc)
        self.assertTrue(st["qualifies_for_cutover"], st["blockers"])
        self.assertEqual(st["fails"], [])

    def test_leader_kills_is_its_own_required_gate(self) -> None:
        self.assertEqual(rc_mod.CUTOVER_GATES["three-node-ha-leader-kills"], ("three-node-ha-leader-kills", 1))
        _record_all_but(self.rc, skip="three-node-ha-leader-kills")
        self.assertEqual(rc_mod.rc_status(self.rc)["missing_gates"], ["three-node-ha-leader-kills"])
        rc_mod.record_gate_result(self.rc, "three-node-ha-leader-kills", "PASS", "lk20", verified_binaries=RT_BINS)
        self.assertTrue(rc_mod.rc_status(self.rc)["qualifies_for_cutover"])

    def test_default_cni_smoke_is_its_own_required_gate(self) -> None:
        self.assertEqual(rc_mod.CUTOVER_GATES["default-cni-smoke"], ("multinode-quickstart", 1))
        _record_all_but(self.rc, skip="default-cni-smoke")
        self.assertEqual(rc_mod.rc_status(self.rc)["missing_gates"], ["default-cni-smoke"])
        # The 462 pair (explicit CNI/DNS/node-IP flags) never stands in for it.
        for _ in range(2):
            rc_mod.record_gate_result(self.rc, "conformance-100-run", "PASS", "c100", verified_binaries=RT_BINS)
        self.assertEqual(rc_mod.rc_status(self.rc)["missing_gates"], ["default-cni-smoke"])
        rc_mod.record_gate_result(self.rc, "multinode-quickstart", "PASS", "mnq", verified_binaries=["rustkube"])
        self.assertTrue(rc_mod.rc_status(self.rc)["qualifies_for_cutover"])

    def test_negative_standard_ha_pass_does_not_satisfy_leader_kills(self) -> None:
        _record_all_but(self.rc, skip="three-node-ha-leader-kills")
        rc_mod.record_gate_result(self.rc, "three-node-ha", "PASS", "again", verified_binaries=RT_BINS)
        self.assertEqual(rc_mod.rc_status(self.rc)["missing_gates"], ["three-node-ha-leader-kills"])

    def test_negative_fail_before_pass_still_blocks(self) -> None:
        fid = self._fail()
        _record_all_but(self.rc)
        st = rc_mod.rc_status(self.rc)
        self.assertFalse(st["qualifies_for_cutover"])
        self.assertEqual(st["missing_gates"], ["three-node-ha"])
        self.assertEqual(st["gates"]["three-node-ha"]["unwaived_fails"], [fid])
        self.assertTrue(any(fid in b and "unwaived FAIL" in b for b in st["blockers"]), st["blockers"])

    def test_negative_fail_after_pass_still_blocks(self) -> None:
        _record_all_but(self.rc)
        self._fail("shadow-soak")
        st = rc_mod.rc_status(self.rc)
        self.assertEqual((st["qualifies_for_cutover"], st["missing_gates"]), (False, ["shadow-soak"]))

    def test_negative_fail_on_informative_gate_blocks(self) -> None:
        _record_all_but(self.rc)
        fid = self._fail("ha-chaos-extra")
        st = rc_mod.rc_status(self.rc)
        self.assertFalse(st["qualifies_for_cutover"])
        self.assertEqual(st["missing_gates"], [])
        self.assertTrue(any(fid in b for b in st["blockers"]))

    def test_incomplete_does_not_block(self) -> None:
        rc_mod.record_gate_result(self.rc, "test-crash-powerloss", "INCOMPLETE", "preempted", verified_binaries=RT_BINS)
        _record_all_but(self.rc)
        self.assertTrue(rc_mod.rc_status(self.rc)["qualifies_for_cutover"])

    def test_waiver_unblocks_only_the_named_fail(self) -> None:
        f1, f2 = self._fail(), self._fail()
        _record_all_but(self.rc)
        self.assertEqual(rc_mod.main(["waive", "--rc", str(self.rc), "--fail-id", f1, "--reason", REASON,
                                      "--by", "supervisor"]), 0)
        st = rc_mod.rc_status(self.rc)
        self.assertEqual(st["gates"]["three-node-ha"]["unwaived_fails"], [f2])
        self.assertFalse(st["qualifies_for_cutover"])
        rc_mod.record_waiver(self.rc, f2, REASON, "supervisor")
        st = rc_mod.rc_status(self.rc)
        self.assertTrue(st["qualifies_for_cutover"], st["blockers"])
        self.assertEqual([(f["id"], f["waived"], f["waiver_reason"]) for f in st["fails"]],
                         [(f1, True, REASON), (f2, True, REASON)])
        self.assertNotIn("waiver", st["informative_gates"])

    def test_negative_waiver_refusals(self) -> None:
        fid = self._fail()
        rc_mod.record_gate_result(self.rc, "shadow-soak", "PASS", "p", verified_binaries=RT_BINS)
        _, _, entries, _ = rc_mod.read_results(self.rc)
        pass_id = rc_mod.entry_id(entries[-1])
        for kw, why in (({"fail_id": "0" * 16}, "no recorded FAIL"),
                        ({"fail_id": pass_id}, "no recorded FAIL"),
                        ({"reason": "flaky"}, "at least 20"),
                        ({"by": " "}, "needs --by")):
            args = {"fail_id": fid, "reason": REASON, "by": "supervisor", **kw}
            with self.subTest(kw=kw), self.assertRaisesRegex(rc_mod.RcError, why):
                rc_mod.record_waiver(self.rc, args["fail_id"], args["reason"], args["by"])
        rc_mod.record_waiver(self.rc, fid, REASON, "supervisor")
        with self.assertRaisesRegex(rc_mod.RcError, "already waived"):
            rc_mod.record_waiver(self.rc, fid, REASON, "supervisor")

    def test_negative_waiver_cannot_count_as_a_pass(self) -> None:
        fid = self._fail("shadow-soak")
        _record_all_but(self.rc, skip="shadow-soak")
        rc_mod.record_waiver(self.rc, fid, REASON, "supervisor")
        st = rc_mod.rc_status(self.rc)
        self.assertEqual(st["missing_gates"], ["shadow-soak"])
        self.assertEqual(st["gates"]["shadow-soak"]["runs"], 1)

    def test_negative_waiver_from_other_rc_rejected(self) -> None:
        fid = self._fail()
        _record_all_but(self.rc)
        w = rc_mod.record_waiver(self.rc, fid, REASON, "supervisor")
        results = self.rc.parent / "results.jsonl"
        lines = results.read_text().splitlines()
        forged = dict(w, rc_id="rc9")  # a waiver line for another RC never applies here
        results.write_text("\n".join(lines[:-1] + [json.dumps(forged)]) + "\n")
        st = rc_mod.rc_status(self.rc)
        self.assertFalse(st["qualifies_for_cutover"])
        self.assertEqual(st["gates"]["three-node-ha"]["unwaived_fails"], [fid])


if __name__ == "__main__":
    unittest.main()
