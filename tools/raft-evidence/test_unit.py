"""python3 -m unittest discover -s tools/raft-evidence -p test_unit.py"""
from __future__ import annotations

import json
import pathlib
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import publish  # noqa: E402

CRASH = {
    "passed": True, "gate_gaps": ["fake-runtime-uncovered-criteria"], "config": {"kill_cycles": 1500},
    "exit_criteria": {"lost_acknowledged_writes": 0},
    "scenarios": {"kill": {"kill_cycles": 1500, "kills_under_write_load": 1100, "total_acks": 9}},
}
DST = {
    "passed": False, "seeds": 5, "simulated_seconds": 30, "acknowledged_ops": 7, "elections": 3,
    "faults": {"crashes": 2}, "controls": [{"planted": "DoubleVote"}],
    "failures": [{"seed": "0x1", "replay": "HA_NEMESIS_ONE=0x1 …", "error": "stale read"}],
}


class PublishTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = pathlib.Path(tmp.name)
        (self.dir / "state").mkdir()

    def publish(self, commit: str, suites: list[str], reports: dict[str, object]) -> dict:
        for suite, report in reports.items():
            d = self.dir / "reports" / f"ha-{suite}-{commit}"
            d.mkdir(parents=True)
            (d / "report.json").write_text(report if isinstance(report, str) else json.dumps(report))
        (self.dir / "reports").mkdir(exist_ok=True)
        publish.main(["--reports", str(self.dir / "reports"), "--state", str(self.dir / "state"),
                      "--suites", json.dumps(suites), "--commit", commit, "--profile", "gate",
                      "--run-url", f"https://example.test/{commit}", "--now", "2026-12-22T00:00:00Z"])
        return json.loads((self.dir / "state" / "evidence.json").read_text())["suites"]

    def badge(self) -> dict:
        return json.loads((self.dir / "state" / "badge.json").read_text())

    def test_a_short_run_does_not_replace_the_1000_crash_run(self) -> None:
        self.publish("aaaa", ["crash-powerloss"], {"crash-powerloss": CRASH})
        short = {**CRASH, "config": {"kill_cycles": 30}}
        suites = self.publish("bbbb", ["crash-powerloss"], {"crash-powerloss": short})
        self.assertEqual(suites["crash-1000"]["commit"], "aaaa")
        self.assertEqual(suites["crash-powerloss"]["commit"], "bbbb")
        self.assertEqual([h["commit"] for h in suites["crash-powerloss"]["history"]], ["bbbb", "aaaa"])
        self.assertIn("re-adoption", suites["crash-1000"]["limits"][0])

    def test_missing_and_broken_reports_are_failures(self) -> None:
        suites = self.publish("aaaa", ["raft-dst", "etcd-robustness", "raft-crash-rig"],
                              {"etcd-robustness": "{", "raft-crash-rig": {"passed": True}})
        self.assertEqual([s["passed"] for s in suites.values()], [False] * 3)
        self.assertEqual(self.badge()["message"], "0/3 suites pass")

    def test_a_failure_replaces_an_older_pass_and_shows_its_replay(self) -> None:
        good = {**DST, "passed": True, "failures": []}
        self.assertTrue(self.publish("aaaa", ["raft-dst"], {"raft-dst": good})["raft-dst"]["passed"])
        self.assertEqual(self.badge()["color"], "brightgreen")
        bad = self.publish("bbbb", ["raft-dst"], {"raft-dst": DST})["raft-dst"]
        self.assertFalse(bad["passed"])
        self.assertIn("HA_NEMESIS_ONE=0x1", bad["limits"][0])
        self.assertEqual(self.badge()["color"], "red")

    def test_every_workflow_suite_is_known(self) -> None:
        text = (pathlib.Path(__file__).parents[2] / ".github/workflows/ha-3node.yml").read_text()
        known = text.split("known = [", 1)[1].split("]", 1)[0]
        for suite in json.loads(f"[{known}]"):
            self.assertIn(suite, publish.SUITES)


if __name__ == "__main__":
    unittest.main()
