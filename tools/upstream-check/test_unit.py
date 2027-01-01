"""Acceptance tests for run accounting and differential projections."""
import csv
import importlib.util
import json
import tempfile
import unittest
from pathlib import Path


def load(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name + ".py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


gate = load("evidence")
pair = load("compare")


class Acceptance(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.runs = [self.make(i) for i in range(1, 4)]
        self.reference = gate.inventory(self.runs[0])

    def make(self, i, **changes):
        p = self.root / str(i)
        p.mkdir(exist_ok=True)
        meta = dict(attempt=i, uninterrupted=True, run_id=str(i), sha256="a"*64,
                    mode="serial" if i == 3 else "parallel")
        meta.update(changes)
        (p / "build.json").write_text(json.dumps(meta))
        for name, (key, size) in gate.SUITES.items():
            with (p / (name + ".csv")).open("w", newline="") as f:
                w = csv.writer(f)
                w.writerow([key, "initial", "rerun"])
                w.writerows((str(n), "passed", "") for n in range(size))
        return p

    def test_clean(self):
        self.assertTrue(gate.streak(self.runs, self.reference)["qualified"])
        self.assertFalse(gate.streak(self.runs[:2], self.reference)["qualified"])

    def test_missing_or_mixed(self):
        for change in (dict(attempt=5), dict(sha256="b"*64), dict(uninterrupted=False),
                       dict(mode="parallel")):
            self.make(3, **change)
            self.assertFalse(gate.streak(self.runs, self.reference)["qualified"])

    def test_reused(self):
        with self.assertRaises(ValueError):
            gate.streak(self.runs + self.runs[:1], self.reference)

    def test_reused_report(self):
        duplicate = self.runs[1] / "conformance.csv"
        duplicate.unlink()
        duplicate.symlink_to(self.runs[0] / "conformance.csv")
        with self.assertRaisesRegex(ValueError, "reused result"):
            gate.streak(self.runs, self.reference)

    def test_retries_and_duplicates(self):
        f = self.runs[1] / "kubectl.csv"
        original = f.read_text()
        for row in ("0,failed,passed", "0,passed,passed", "1,passed,", "0,skipped,"):
            f.write_text(original.replace("0,passed,", row, 1))
            self.assertEqual(gate.streak(self.runs, self.reference)["clean_streak"], 1)

    def test_junit_preserves_failures_and_skips(self):
        xml = self.root / "junit.xml"
        xml.write_text("""<testsuite>
        <testcase name="[It] unrelated"><skipped/></testcase>
        <testcase name="[It] one"><skipped/></testcase>
        <testcase name="[It] two"><flakyFailure/></testcase>
        <testcase name="[AfterSuite]"><failure/></testcase>
        </testsuite>""")
        rows = gate.junit_rows([xml], "spec", {"one", "two"})
        self.assertEqual([r["initial"] for r in rows], ["skipped", "passed", "failed"])
        self.assertEqual(rows[1]["rerun"], "yes")

    def test_projections(self):
        a = pair.project(200, {"metadata": {"uid": "a"}, "data": {"x": "1"}})
        self.assertEqual(a, pair.project(200, {"metadata": {"uid": "b"}, "data": {"x": "1"}}))
        self.assertNotEqual(a, pair.project(200, {"data": {"x": "2"}}))
        self.assertNotEqual(a, pair.project(409, {"data": {"x": "1"}}))

    def test_alternative_patterns_preserve_driver(self):
        name = "[Driver: local] [Testpattern: Dynamic PV (block volmode)] resize"
        self.assertEqual(gate.scenario(name), gate.scenario(name.replace("block", "filesystem")))
        self.assertNotEqual(gate.scenario(name), gate.scenario(name.replace("local", "network")))

    def test_unknown_skip_is_visible(self):
        self.assertEqual(gate.classify({"category": "unexpected"}), "needs triage")


if __name__ == "__main__":
    unittest.main()
