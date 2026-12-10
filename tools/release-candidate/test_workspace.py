#!/usr/bin/env python3
"""F-083 rc cut criterion: non-root full-workspace nextest evidence (workspace-test.sh + cut).

The real script runs against a throwaway git repo with a fake `cargo` on PATH
that writes a nextest JUnit file, so the provenance contract is exercised end
to end without building anything. unittest asserts only (holds under -O/-OO).
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

RC_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(RC_DIR))
import rc as rc_mod  # noqa: E402
from test_unit import _make_fake_bins, _make_fake_repo  # noqa: E402

SCRIPT = RC_DIR / "workspace-test.sh"
FAKE_CARGO = r"""#!/usr/bin/env bash
# fake cargo: `cargo nextest --version` and `cargo nextest run ...` (writes JUnit from $FAKE_JUNIT)
if [ "$1 $2" = "nextest --version" ]; then echo "cargo-nextest 0.9.fake"; exit 0; fi
if [ "$1 $2" = "nextest run" ]; then
  d="${CARGO_TARGET_DIR:-$PWD/target}/nextest/default"; mkdir -p "$d"
  [ -n "$FAKE_JUNIT" ] && cp "$FAKE_JUNIT" "$d/rc-workspace-junit.xml"
  exit "${FAKE_EXIT:-0}"
fi
exit 1
"""


def junit(cases: dict[str, bool]) -> str:
    body = "".join(
        f'<testcase classname="{c.split("::", 1)[0]}" name="{c.split("::", 1)[1]}">'
        + ("" if ok else '<failure message="boom"/>') + "</testcase>"
        for c, ok in cases.items())
    return f'<?xml version="1.0"?><testsuites><testsuite name="ws">{body}</testsuite></testsuites>'


FINDINGS_HEAD = "id\tseverity\ttitle\towner\taffects\tstatus\tfix_commit\tverified_by\tnotes\n"


class WorkspaceEvidenceTests(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        self.root = Path(self._td.name)
        self.repo, self.sha = _make_fake_repo(self.root)
        fake = self.root / "fakebin"
        fake.mkdir()
        for name, text in (("cargo", FAKE_CARGO), ("cargo-nextest", "#!/bin/sh\nexit 0\n"),
                           ("rustc", "#!/bin/sh\necho rustc 1.100.1-fake\n")):
            (fake / name).write_text(text)
            (fake / name).chmod(0o755)
        self.env = dict(os.environ, PATH=f"{fake}:{os.environ['PATH']}", CARGO_TARGET_DIR=str(self.root / "target"))
        self.findings = self.root / "FINDINGS.tsv"
        self.findings.write_text(FINDINGS_HEAD
                                 + "F-082\tP1\tkubelet reds\tmain\trk-kubelet\tFIXING\t\t\t\n"
                                 + "F-090\tP2\tno owner\t\trk-x\tOPEN\t\t\t\n"
                                 + "F-091\tP2\tfixed\tmain\trk-x\tCLOSED\tabc\tverifier\t\n")

    def tearDown(self) -> None:
        self._td.cleanup()

    def run_script(self, cases: dict[str, bool] | None, exit_code: int = 0, commit: str | None = None) -> tuple[int, Path]:
        out = self.root / f"ev{len(list(self.root.glob('ev*')))}"
        env = dict(self.env, FAKE_EXIT=str(exit_code), FAKE_JUNIT="")
        if cases is not None:
            j = self.root / f"j{len(list(self.root.glob('j*')))}.xml"
            j.write_text(junit(cases))
            env["FAKE_JUNIT"] = str(j)
        p = subprocess.run(["bash", str(SCRIPT), commit or self.sha, str(out)], cwd=self.repo, env=env,
                           capture_output=True, text=True, check=False)
        return p.returncode, out

    def evidence(self, out: Path, reds: str | None = None) -> dict:
        kr = None
        if reds is not None:
            kr = self.root / "reds.tsv"
            kr.write_text(reds)
        return rc_mod.workspace_evidence(out, self.sha, kr, self.findings)

    def test_green_run_is_accepted_and_non_root(self) -> None:
        code, out = self.run_script({"rk-a::t1": True, "rk-b::t2": True})
        self.assertEqual(code, 0)
        prov = json.loads((out / "provenance.json").read_text())
        self.assertEqual((prov["commit"], prov["euid"], prov["complete"]), (self.sha, os.geteuid(), True))
        ev = self.evidence(out)
        self.assertEqual((ev["tests"], ev["failed"], ev["allowed_reds"]), (2, 0, []))

    def test_registered_owned_red_is_allowed_and_recorded(self) -> None:
        code, out = self.run_script({"rk-kubelet::r6": False, "rk-a::t1": True}, exit_code=100)
        self.assertEqual(code, 100)
        ev = self.evidence(out, "# test\tfinding\nrk-kubelet::r6\tF-082\n")
        self.assertEqual(ev["allowed_reds"], [{"test": "rk-kubelet::r6", "finding": "F-082", "owner": "main"}])

    def test_negative_unregistered_red_refused(self) -> None:
        _, out = self.run_script({"rk-kubelet::r6": False}, exit_code=100)
        with self.assertRaisesRegex(rc_mod.RcError, "unregistered red: rk-kubelet::r6"):
            self.evidence(out)

    def test_negative_red_on_unowned_closed_or_unknown_finding_refused(self) -> None:
        _, out = self.run_script({"rk-x::t": False}, exit_code=100)
        for fid, why in (("F-090", "has no owner"), ("F-091", "is CLOSED"), ("F-999", "is not in")):
            with self.subTest(fid=fid), self.assertRaisesRegex(rc_mod.RcError, why):
                self.evidence(out, f"rk-x::t\t{fid}\n")

    def test_negative_build_failure_is_incomplete(self) -> None:
        code, out = self.run_script(None, exit_code=101)
        self.assertEqual(code, 101)
        with self.assertRaisesRegex(rc_mod.RcError, "missing junit.xml|did not complete"):
            self.evidence(out)

    def test_negative_other_commit_refused(self) -> None:
        _, out = self.run_script({"rk-a::t1": True})
        with self.assertRaisesRegex(rc_mod.RcError, "not the candidate"):
            rc_mod.workspace_evidence(out, "f" * 40, None, self.findings)

    def test_negative_root_or_tampered_evidence_refused(self) -> None:
        _, out = self.run_script({"rk-a::t1": True})
        prov = json.loads((out / "provenance.json").read_text())
        (out / "provenance.json").write_text(json.dumps(dict(prov, euid=0)))
        with self.assertRaisesRegex(rc_mod.RcError, "NON-ROOT"):
            self.evidence(out)
        (out / "provenance.json").write_text(json.dumps(prov))
        (out / "junit.xml").write_text(junit({"rk-a::t1": True, "rk-a::t2": True}))
        with self.assertRaisesRegex(rc_mod.RcError, "does not match the provenance"):
            self.evidence(out)

    def test_negative_script_refuses_wrong_head_or_dirty_tree(self) -> None:
        code, _ = self.run_script({"rk-a::t1": True}, commit="HEAD~0^{tree}")
        self.assertEqual(code, 2)
        (self.repo / "Cargo.toml").write_text((self.repo / "Cargo.toml").read_text() + "\n# dirty\n")
        code, _ = self.run_script({"rk-a::t1": True})
        self.assertEqual(code, 2)

    def test_cut_records_evidence_in_manifest(self) -> None:
        _, out = self.run_script({"rk-a::t1": True})
        bins = self.root / "bins"
        _make_fake_bins(bins)
        code = rc_mod.main(["cut", "--rc-id", "rcx", "--commit", self.sha, "--repo", str(self.repo),
                            "--from-bin-dir", str(bins), "--out-dir", str(self.root / "rc"),
                            "--workspace-evidence", str(out), "--findings", str(self.findings)])
        self.assertEqual(code, 0)
        man = self.root / "rc" / "rcx" / "manifest.json"
        ws = json.loads(man.read_text())["workspace_tests"]
        self.assertEqual((ws["commit"], ws["runner_euid"], ws["tests"]), (self.sha, os.geteuid(), 1))
        blockers = rc_mod.rc_status(man)["blockers"]
        self.assertFalse(any("workspace test" in b for b in blockers), blockers)

    def test_negative_real_cut_without_evidence_refused_before_building(self) -> None:
        with mock.patch.object(rc_mod, "build_via_colab") as build:
            code = rc_mod.main(["cut", "--rc-id", "rcy", "--commit", self.sha, "--repo", str(self.repo),
                                "--builder", "colab", "--out-dir", str(self.root / "rc")])
        self.assertEqual(code, 1)
        build.assert_not_called()
        self.assertFalse((self.root / "rc" / "rcy").exists())

    def test_negative_red_candidate_refused_before_building(self) -> None:
        _, out = self.run_script({"rk-kubelet::r6": False}, exit_code=100)
        with mock.patch.object(rc_mod, "build_via_colab") as build:
            code = rc_mod.main(["cut", "--rc-id", "rcz", "--commit", self.sha, "--repo", str(self.repo),
                                "--builder", "colab", "--out-dir", str(self.root / "rc"),
                                "--workspace-evidence", str(out), "--findings", str(self.findings)])
        self.assertEqual(code, 1)
        build.assert_not_called()

    def test_status_blocks_manifest_without_evidence(self) -> None:
        bins = self.root / "bins"
        _make_fake_bins(bins)
        rc_mod.main(["cut", "--rc-id", "rcw", "--commit", self.sha, "--repo", str(self.repo),
                     "--from-bin-dir", str(bins), "--out-dir", str(self.root / "rc")])
        blockers = rc_mod.rc_status(self.root / "rc" / "rcw" / "manifest.json")["blockers"]
        self.assertTrue(any("no non-root full-workspace test evidence" in b for b in blockers), blockers)


if __name__ == "__main__":
    unittest.main()
