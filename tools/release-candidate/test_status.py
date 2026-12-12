#!/usr/bin/env python3
"""Tests for `status` and `record-conformance` (Policy 18 qualification, fail-closed).

Checks raise AssertionError via unittest asserts (never bare `assert`), so the
suite holds under -O/-OO.
"""

from __future__ import annotations

import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

RC_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(RC_DIR))
import rc as rc_mod  # noqa: E402
from test_hooks import _make_rc_fixture  # noqa: E402

SPEC_IDS = [sid for path in sorted((RC_DIR.parent / "nightly-conformance/slices").glob("s??.ids"))
            for sid in path.read_text().splitlines()]
RT_BINS = ["rustkube-server-single", "rustkube-rt"]


def _record_all_but(rc: Path, skip: str | None = None) -> None:
    for gate, (source, need) in rc_mod.CUTOVER_GATES.items():
        if gate == skip:
            continue
        for attempt in range(need):
            vb = None if source in rc_mod.BINARYLESS_GATES else RT_BINS
            rc_mod.record_gate_result(rc, source, "PASS", f"log/{source}/{attempt}", verified_binaries=vb)


def _conf_run(root: Path, manifest: Path, *, passed: int = rc_mod.CONFORMANCE_TOTAL, notrun: int = 0,
              notrun_status: str = "notrun", mode: str = "full", status: str = "complete", commit: str | None = None,
              server_sha: str | None = None, regressions: int = 0) -> Path:
    m = json.loads(manifest.read_text())
    rd = root / f"run-{len(list(root.glob('run-*')))}"
    rd.mkdir()
    (rd / "META").write_text(f"DATE=2026-12-08\nRUN_ID={rd.name}\nSHA={commit or m['commit']}\nMODE={mode}\nSTATUS={status}\n")
    rows = []
    for i, sid in enumerate(SPEC_IDS):
        st = "passed" if i < passed else (notrun_status if i < passed + notrun else "failed")
        rows.append({"id": sid, "slice": "s01", "status": st, "time": 1.0, "message": ""})
    (rd / "results.json").write_text(json.dumps(rows))
    sums = []
    for name in ("rustkube-server-single", "rustkube-anchor", "rustkube-rt", "rustkube-launch"):
        sha = m["binaries"].get(name, m["binaries"]["rustkube"])["sha256"]  # aliases hash to the multicall exe
        if name == "rustkube-server-single" and server_sha:
            sha = server_sha
        sums.append(f"{sha}  {name}")
    (rd / "SHA256SUMS").write_text("\n".join(sums) + "\n")
    (rd / "diff.txt").write_text("# vs prev\n" + "".join(f"REGRESSION\ts01\tid{i}\tmsg\n" for i in range(regressions)))
    return rd


class TestStatus(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        self.root = Path(self._td.name)
        self.rc, self.bin_dir = _make_rc_fixture(self.root)

    def tearDown(self) -> None:
        self._td.cleanup()

    def test_empty_rc_does_not_qualify(self) -> None:
        st = rc_mod.rc_status(self.rc)
        self.assertFalse(st["qualifies_for_cutover"])
        self.assertEqual(sorted(st["missing_gates"]), sorted(rc_mod.CUTOVER_GATES))
        self.assertEqual(rc_mod.main(["status", "--rc", str(self.rc)]), 3)

    def test_all_gates_recorded_qualifies(self) -> None:
        _record_all_but(self.rc)
        rc_mod.record_gate_result(self.rc, "test-homelab-operator-stack", "PASS", "x", verified_binaries=RT_BINS)
        st = rc_mod.rc_status(self.rc)
        self.assertTrue(st["qualifies_for_cutover"], st["missing_gates"])
        self.assertEqual(st["informative_gates"], ["test-homelab-operator-stack"])
        self.assertEqual(rc_mod.main(["status", "--rc", str(self.rc)]), 0)

    def test_each_missing_gate_blocks(self) -> None:
        for gate in rc_mod.CUTOVER_GATES:
            with self.subTest(gate=gate), tempfile.TemporaryDirectory() as td:
                rc, _ = _make_rc_fixture(Path(td))
                _record_all_but(rc, skip=gate)
                st = rc_mod.rc_status(rc)
                self.assertFalse(st["qualifies_for_cutover"])
                self.assertEqual(st["missing_gates"], [gate])

    def test_negative_one_conformance_pass_is_not_enough(self) -> None:
        _record_all_but(self.rc, skip="conformance-100")
        rc_mod.record_gate_result(self.rc, "conformance-100-run", "PASS", "one", verified_binaries=RT_BINS)
        self.assertEqual(rc_mod.rc_status(self.rc)["missing_gates"], ["conformance-100"])

    def test_negative_pass_without_verified_binary_never_counts(self) -> None:
        _record_all_but(self.rc, skip="shadow-soak")
        e = rc_mod.record_gate_result(self.rc, "shadow-soak", "PASS", "x", counts_for_gate=True)
        self.assertFalse(e["counts_for_gate"])
        self.assertIn("no staged binary verified", e["notes"])
        self.assertEqual(rc_mod.rc_status(self.rc)["missing_gates"], ["shadow-soak"])

    def test_negative_hand_edited_counting_line_without_binaries_ignored(self) -> None:
        _record_all_but(self.rc, skip="three-node-ha")
        e = rc_mod.record_gate_result(self.rc, "three-node-ha", "FAIL", "x", verified_binaries=RT_BINS)
        e.update(verdict="PASS", counts_for_gate=True)
        e.pop("verified_binaries")
        results = self.rc.parent / "results.jsonl"
        with results.open("a") as fh:
            fh.write(json.dumps(e) + "\n")
        self.assertEqual(rc_mod.rc_status(self.rc)["missing_gates"], ["three-node-ha"])

    def test_negative_pre_built_manifest_never_qualifies(self) -> None:
        m = json.loads(self.rc.read_text())
        m["builder"] = "pre-built"
        self.rc.write_text(json.dumps(m))
        _record_all_but(self.rc)
        st = rc_mod.rc_status(self.rc)
        self.assertEqual(st["missing_gates"], [])
        self.assertFalse(st["qualifies_for_cutover"])
        self.assertEqual(len(st["blockers"]), 1)
        self.assertIn("no build provenance", st["blockers"][0])
        self.assertEqual(rc_mod.main(["status", "--rc", str(self.rc)]), 3)

    def test_negative_result_for_other_manifest_rejected(self) -> None:
        _record_all_but(self.rc)
        results = self.rc.parent / "results.jsonl"
        lines = results.read_text().splitlines()
        forged = json.loads(lines[0])
        forged["manifest_sha256"] = "0" * 64
        results.write_text("\n".join(lines + [json.dumps(forged)]) + "\n")
        st = rc_mod.rc_status(self.rc)
        self.assertFalse(st["qualifies_for_cutover"])
        self.assertEqual(len(st["rejected_result_lines"]), 1)
        self.assertIn("manifest_sha256", st["rejected_result_lines"][0])

    def test_negative_rebuilt_manifest_orphans_old_results(self) -> None:
        _record_all_but(self.rc)
        m = json.loads(self.rc.read_text())
        m["binaries"]["rustkube"]["sha256"] = "f" * 64
        self.rc.write_text(json.dumps(m))
        st = rc_mod.rc_status(self.rc)
        self.assertFalse(st["qualifies_for_cutover"])
        self.assertEqual(sorted(st["missing_gates"]), sorted(rc_mod.CUTOVER_GATES))


MIRROR_OV = {"rk-shadow-mirror": {"sha256": "d" * 64, "commit": "c" * 40}}


class TestHarnessOverride(unittest.TestCase):
    """Policy-18 ruling: only rk-shadow-mirror, only on shadow-soak, always shown."""

    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        self.rc, _ = _make_rc_fixture(Path(self._td.name))

    def tearDown(self) -> None:
        self._td.cleanup()

    def test_mirror_override_counts_and_is_shown(self) -> None:
        _record_all_but(self.rc, skip="shadow-soak")
        e = rc_mod.record_gate_result(self.rc, "shadow-soak", "PASS", "soak", harness_overrides=MIRROR_OV,
                                      verified_binaries=["rustkube-server-single"])
        self.assertTrue(e["counts_for_gate"])
        st = rc_mod.rc_status(self.rc)
        self.assertTrue(st["qualifies_for_cutover"])
        self.assertEqual(st["gates"]["shadow-soak"]["harness_overrides"], [f"rk-shadow-mirror={'d' * 64}@{'c' * 40}"])
        self.assertEqual(st["gates"]["three-node-ha"]["harness_overrides"], [])

    def test_negative_server_override_refused(self) -> None:
        with self.assertRaisesRegex(rc_mod.RcError, "not allowed for gate 'shadow-soak'"):
            rc_mod.record_gate_result(self.rc, "shadow-soak", "PASS", "x", verified_binaries=["rk-shadow-mirror"],
                                      harness_overrides={"rustkube-server-single": MIRROR_OV["rk-shadow-mirror"]})
        self.assertFalse((self.rc.parent / "results.jsonl").exists())

    def test_negative_mirror_override_on_other_gate_refused(self) -> None:
        with self.assertRaisesRegex(rc_mod.RcError, "not allowed for gate 'three-node-ha'"):
            rc_mod.record_gate_result(self.rc, "three-node-ha", "PASS", "x", harness_overrides=MIRROR_OV,
                                      verified_binaries=["rustkube-server-single"])

    def test_negative_malformed_or_double_override_refused(self) -> None:
        for ov, vb in (({"rk-shadow-mirror": {"sha256": "d" * 64, "commit": "abc"}}, ["rustkube-server-single"]),
                       (MIRROR_OV, ["rustkube-server-single", "rk-shadow-mirror"])):
            with self.subTest(ov=ov, vb=vb), self.assertRaises(rc_mod.RcError):
                rc_mod.record_gate_result(self.rc, "shadow-soak", "PASS", "x", harness_overrides=ov,
                                          verified_binaries=vb)

    def test_negative_hand_edited_server_override_never_counts(self) -> None:
        _record_all_but(self.rc, skip="shadow-soak")
        e = rc_mod.record_gate_result(self.rc, "shadow-soak", "PASS", "x", verified_binaries=["rk-shadow-mirror"])
        e["harness_overrides"] = {"rustkube-server-single": MIRROR_OV["rk-shadow-mirror"]}
        with (self.rc.parent / "results.jsonl").open("a") as fh:
            fh.write(json.dumps(e) + "\n")
        lines = (self.rc.parent / "results.jsonl").read_text().splitlines()
        (self.rc.parent / "results.jsonl").write_text("\n".join(l for l in lines
                                                               if json.loads(l)["gate"] != "shadow-soak"
                                                               or "harness_overrides" in l) + "\n")
        self.assertEqual(rc_mod.rc_status(self.rc)["missing_gates"], ["shadow-soak"])

    def test_negative_duplicate_override_refused(self) -> None:
        args = ["record", "--rc", str(self.rc), "--gate", "shadow-soak", "--verdict", "PASS", "--log-ref", "x",
                "--verified-binaries", "rustkube-server-single",
                "--harness-override", f"rk-shadow-mirror={'e' * 64}@{'c' * 40}",
                "--harness-override", f"rk-shadow-mirror={'d' * 64}@{'c' * 40}"]
        self.assertEqual(rc_mod.main(args), 1)
        self.assertFalse((self.rc.parent / "results.jsonl").exists())

    def test_cli_parses_override(self) -> None:
        code = rc_mod.main(["record", "--rc", str(self.rc), "--gate", "shadow-soak", "--verdict", "PASS",
                            "--log-ref", "x", "--verified-binaries", "rustkube-server-single",
                            "--harness-override", f"rk-shadow-mirror={'d' * 64}@{'c' * 40}"])
        self.assertEqual(code, 0)
        self.assertEqual(rc_mod.main(["record", "--rc", str(self.rc), "--gate", "shadow-soak", "--verdict", "PASS",
                                      "--log-ref", "x", "--verified-binaries", "rk-shadow-mirror",
                                      "--harness-override", f"rustkube-server-single={'d' * 64}@{'c' * 40}"]), 1)

class TestRecordConformance(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        self.root = Path(self._td.name)
        self.rc, _ = _make_rc_fixture(self.root / "rcroot")
        self.runs = self.root / "runs"
        self.runs.mkdir()

    def tearDown(self) -> None:
        self._td.cleanup()

    def _verdicts(self, **kw: object) -> dict[str, object]:
        return rc_mod.conformance_verdicts(self.rc, _conf_run(self.runs, self.rc, **kw))

    def test_full_pass_counts_for_both(self) -> None:
        v = self._verdicts()
        self.assertEqual((v["conformance-70-run"], v["conformance-100-run"]), ("PASS", "PASS"))
        self.assertEqual(v["verified_binaries"],
                         ["rustkube-anchor", "rustkube-launch", "rustkube-rt", "rustkube-server-single"])

    def test_partial_pass_counts_for_70_only(self) -> None:
        v = self._verdicts(passed=400)
        self.assertEqual((v["conformance-70-run"], v["conformance-100-run"]), ("PASS", "FAIL"))

    def test_regression_fails_70(self) -> None:
        v = self._verdicts(passed=400, regressions=1)
        self.assertEqual(v["conformance-70-run"], "FAIL")

    def test_negative_notrun_spec_is_incomplete(self) -> None:
        v = self._verdicts(passed=461, notrun=1)
        self.assertEqual((v["conformance-70-run"], v["conformance-100-run"]), ("INCOMPLETE", "INCOMPLETE"))

    def test_negative_interrupted_or_unscheduled_spec_is_incomplete(self) -> None:
        for st in ("interrupted", "unscheduled"):
            with self.subTest(st=st):
                v = self._verdicts(passed=461, notrun=1, notrun_status=st)
                self.assertEqual((v["conformance-70-run"], v["conformance-100-run"]), ("INCOMPLETE", "INCOMPLETE"))

    def test_negative_partial_or_stopped_run_is_incomplete(self) -> None:
        for kw in ({"mode": "partial"}, {"status": "stopped"}):
            with self.subTest(**kw):
                self.assertEqual(self._verdicts(**kw)["conformance-100-run"], "INCOMPLETE")

    def test_negative_thin_lto_nightly_build_refused(self) -> None:
        with self.assertRaisesRegex(rc_mod.RcError, "not the RC build"):
            self._verdicts(server_sha="e" * 64)

    def test_negative_other_commit_refused(self) -> None:
        with self.assertRaisesRegex(rc_mod.RcError, "is not RC commit"):
            self._verdicts(commit="b" * 40)

    def test_wrong_spec_coverage_never_counts(self) -> None:
        for bad in ({"id": SPEC_IDS[0]}, {"id": "foreign"}, {"id": None}, {"status": "unknown"},
                    {"status": None}):
            with self.subTest(bad=bad):
                rd = _conf_run(self.runs, self.rc)
                results = rd / "results.json"
                rows = json.loads(results.read_text())
                rows[-1].update(bad)
                results.write_text(json.dumps(rows))
                v = rc_mod.conformance_verdicts(self.rc, rd)
                self.assertEqual((v["conformance-70-run"], v["conformance-100-run"]),
                                 ("INCOMPLETE", "INCOMPLETE"))
                self.assertTrue(v["reasons"])

    def test_extra_malformed_row_or_incomplete_slice_is_incomplete(self) -> None:
        rd = _conf_run(self.runs, self.rc)
        results = rd / "results.json"
        good = results.read_text()
        results.write_text(json.dumps(json.loads(good) + [None]))
        self.assertEqual(rc_mod.conformance_verdicts(self.rc, rd)["conformance-70-run"], "INCOMPLETE")
        results.write_text(good)
        with (rd / "META").open("a") as file:
            file.write("INCOMPLETE_SLICES=s01\n")
        self.assertEqual(rc_mod.conformance_verdicts(self.rc, rd)["conformance-100-run"], "INCOMPLETE")

    def test_rerecording_one_run_including_a_copy_counts_once(self) -> None:
        rd = _conf_run(self.runs, self.rc)
        for path in (rd, rd, shutil.copytree(rd, self.runs / "copy")):
            self.assertEqual(rc_mod.main(["record-conformance", "--rc", str(self.rc), "--run-dir", str(path)]), 0)
        gates = rc_mod.rc_status(self.rc)["gates"]
        for name in ("conformance-70", "conformance-100"):
            self.assertFalse(gates[name]["qualified"])
            self.assertEqual(gates[name]["counting_passes"], 1)
            self.assertEqual(gates[name]["runs"], 3)  # Preserve every ledger entry for diagnosis.

    def test_without_run_id_use_measurements_independent_of_order_or_format(self) -> None:
        rd = _conf_run(self.runs, self.rc)
        meta = rd / "META"
        meta.write_text("".join(line for line in meta.read_text().splitlines(True) if not line.startswith("RUN_ID=")))
        first = rc_mod.conformance_verdicts(self.rc, rd)["conformance_run_id"]
        results = rd / "results.json"
        rows = json.loads(results.read_text())[::-1]
        results.write_text(json.dumps(rows, indent=2))
        self.assertEqual(rc_mod.conformance_verdicts(self.rc, rd)["conformance_run_id"], first)
        rows[0]["time"] += 0.1
        results.write_text(json.dumps(rows))
        self.assertNotEqual(rc_mod.conformance_verdicts(self.rc, rd)["conformance_run_id"], first)

    def test_legacy_repeated_log_reference_counts_once(self) -> None:
        for _ in range(2):
            rc_mod.record_gate_result(self.rc, "conformance-100-run", "PASS", "one", verified_binaries=RT_BINS)
        self.assertEqual(rc_mod.rc_status(self.rc)["gates"]["conformance-100"]["counting_passes"], 1)

    def test_cli_records_two_runs_then_status_counts(self) -> None:
        for _ in range(2):
            rd = _conf_run(self.runs, self.rc)
            self.assertEqual(rc_mod.main(["record-conformance", "--rc", str(self.rc), "--run-dir", str(rd)]), 0)
        gates = rc_mod.rc_status(self.rc)["gates"]
        self.assertTrue(gates["conformance-70"]["qualified"])
        self.assertTrue(gates["conformance-100"]["qualified"])

    def test_cli_incomplete_run_recorded_but_never_counts(self) -> None:
        for _ in range(2):
            rd = _conf_run(self.runs, self.rc, passed=461, notrun=1)
            self.assertEqual(rc_mod.main(["record-conformance", "--rc", str(self.rc), "--run-dir", str(rd)]), 0)
        gates = rc_mod.rc_status(self.rc)["gates"]
        g70, g100 = gates["conformance-70"], gates["conformance-100"]
        self.assertEqual((g70["qualified"], g70["runs"], g70["latest_verdict"]), (False, 2, "INCOMPLETE"))
        # conformance-100 records only a full 462/462 pass (supervisor ruling 2026-12-08)
        self.assertEqual((g100["qualified"], g100["runs"]), (False, 0))

    def test_cli_460_of_462_records_70_only_never_a_blocking_100_fail(self) -> None:
        rd = _conf_run(self.runs, self.rc, passed=460)
        self.assertEqual(rc_mod.main(["record-conformance", "--rc", str(self.rc), "--run-dir", str(rd)]), 0)
        gates = rc_mod.rc_status(self.rc)["gates"]
        self.assertEqual(gates["conformance-70"]["runs"], 1)
        self.assertEqual(gates["conformance-100"]["runs"], 0)
        self.assertNotEqual(gates["conformance-100"].get("latest_verdict"), "FAIL")


if __name__ == "__main__":
    unittest.main()
