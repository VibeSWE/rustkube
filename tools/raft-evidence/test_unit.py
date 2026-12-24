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

ROBUSTNESS = {
    "total_runs": 100, "passed_runs": 100, "failed_runs": 0, "total_faults_injected": 100,
    "fault_counts_by_type": {"Kill": 100}, "total_kv_operations": 5, "total_watch_events": 6,
    "porcupine_passed": 100, "watch_passed": 100, "serializable_passed": 100,
    "low_traffic_tries": [], "too_slow_runs": 0,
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

    def test_a_too_slow_run_fails_without_looking_like_lost_consistency(self) -> None:
        def robustness(commit: str, **changes: object) -> dict:
            report = {**ROBUSTNESS, **changes}
            return self.publish(commit, ["etcd-robustness"], {"etcd-robustness": report})["etcd-robustness"]

        repeated = robustness("aaaa", low_traffic_tries=[{"try": 1}])
        self.assertTrue(repeated["passed"])
        self.assertIn("1 slow tries repeated", repeated["facts"][-1])
        self.assertEqual(repeated["limits"], [])

        slow = robustness("bbbb", passed_runs=99, failed_runs=1, too_slow_runs=1, low_traffic_tries=[{}] * 3)
        self.assertFalse(slow["passed"])
        self.assertIn("100 of 100", slow["facts"][0])
        self.assertIn("2 slow tries repeated", slow["facts"][-1])
        self.assertIn("below 100 requests/s in every try", slow["limits"][0])

        wrong = robustness("cccc", passed_runs=99, failed_runs=1, porcupine_passed=99)
        self.assertFalse(wrong["passed"])
        self.assertIn("99 of 100", wrong["facts"][0])
        self.assertIn("failed another check", wrong["limits"][0])

    def test_every_workflow_suite_is_known(self) -> None:
        text = (pathlib.Path(__file__).parents[2] / ".github/workflows/ha-3node.yml").read_text()
        known = text.split("known = [", 1)[1].split("]", 1)[0]
        for suite in json.loads(f"[{known}]"):
            self.assertIn(suite, publish.SUITES)


if __name__ == "__main__":
    unittest.main()
