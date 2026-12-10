#!/usr/bin/env python3
"""Offline unit tests for publish.py: python3 -m unittest discover -s tools/conformance-publish -p 'test_*.py'"""
import json
import pathlib
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import publish  # noqa: E402


def write_run(d: pathlib.Path, sha: str, status: str, rows: list[tuple[str, str]], mode: str = "full") -> pathlib.Path:
    d.mkdir(parents=True, exist_ok=True)
    (d / "META").write_text(f"DATE=2026-12-10\nSHA={sha}\nSHA8={sha[:8]}\nMODE={mode}\nSTATUS=running\nSTATUS={status}\n")
    (d / "results.tsv").write_text("".join(f"{st}\ts00\t3\t{i}\tmsg {i}\n" for st, i in rows))
    return d


def write_retry(d: pathlib.Path, results: dict[str, str]) -> None:
    """rerun/junit_01.xml as nightly-2n.sh pulls it: one testcase per retried spec."""
    (d / "rerun").mkdir(parents=True, exist_ok=True)
    cases = []
    for i, st in results.items():
        body = {"passed": "", "failed": "<failure message='again'/>", "skipped": "<skipped/>"}[st]
        cases.append(f"<testcase name='[It] {i}'>{body}</testcase>")
    (d / "rerun" / "junit_01.xml").write_text(f"<testsuites><testsuite>{''.join(cases)}</testsuite></testsuites>")


class PublishTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = pathlib.Path(self.tmp.name)
        self.state = self.root / "state"

    def tearDown(self):
        self.tmp.cleanup()

    def run_pub(self, results, update=True):
        out, summ, issue = self.root / "out.txt", self.root / "summary.md", self.root / "issue.md"
        for p in (out, summ, issue):
            p.unlink(missing_ok=True)
        args = ["--results", str(results), "--state", str(self.state), "--run-url", "https://example/run/1",
                "--summary-out", str(summ), "--github-output", str(out), "--issue-body-out", str(issue)]
        self.assertEqual(publish.main(args + (["--update-state"] if update else [])), 0)
        kv = dict(l.split("=", 1) for l in out.read_text().splitlines())
        return kv, summ.read_text(), issue.read_text() if issue.exists() else ""

    def test_first_run_publishes_without_regressions(self):
        r = write_run(self.root / "r1", "a" * 40, "complete", [("passed", "A"), ("failed", "B"), ("unscheduled", "C")])
        kv, summ, issue = self.run_pub(r)
        self.assertEqual((kv["pass"], kv["total"], kv["regressed"], kv["published"]), ("1", "462", "false", "true"))
        self.assertIn("No published baseline yet", summ)
        self.assertIn("B: msg B", summ)
        self.assertEqual(issue, "")
        self.assertEqual(json.loads((self.state / "badge.json").read_text())["message"], "1/462")
        line = (self.state / "ratchet.log").read_text().split("\t")
        self.assertEqual(line[8], "qualifying=0")  # GitHub runs never qualify (policy 19)
        self.assertTrue((self.state / "gates.txt").is_file())

    def test_regression_vs_last_complete_run(self):
        self.run_pub(write_run(self.root / "r1", "a" * 40, "complete", [("passed", "A"), ("passed", "B"), ("failed", "C")]))
        kv, summ, issue = self.run_pub(write_run(self.root / "r2", "b" * 40, "complete",
                                                 [("passed", "A"), ("failed", "B"), ("passed", "C")]))
        self.assertEqual((kv["regressions"], kv["regressed"]), ("1", "true"))
        self.assertIn("B: msg B", issue)
        self.assertIn("newly passing: 1", summ)

    def test_timing_parallel_is_not_a_regression(self):
        self.run_pub(write_run(self.root / "r1", "a" * 40, "complete", [("passed", "A")]))
        kv, _, _ = self.run_pub(write_run(self.root / "r2", "b" * 40, "complete", [("timing-parallel", "A")]))
        self.assertEqual(kv["regressed"], "false")

    def test_incomplete_run_keeps_badge_and_baseline(self):
        self.run_pub(write_run(self.root / "r1", "a" * 40, "complete", [("passed", "A"), ("passed", "B")]))
        kv, summ, issue = self.run_pub(write_run(self.root / "r2", "b" * 40, "incomplete", [("failed", "A")]))
        self.assertEqual((kv["regressed"], kv["status"]), ("false", "incomplete"))
        self.assertIn("INCOMPLETE", summ)
        self.assertEqual(json.loads((self.state / "badge.json").read_text())["message"], "2/462")
        self.assertIn("passed\ts00\t3\tB", (self.state / "last-full-results.tsv").read_text())
        st = json.loads((self.state / "status.json").read_text())
        self.assertEqual((st["latest"]["status"], st["last_complete"]["sha8"]), ("incomplete", "a" * 8))

    def test_partial_or_readonly_run_never_writes_state(self):
        kv, summ, _ = self.run_pub(write_run(self.root / "p", "a" * 40, "complete", [("passed", "A")], mode="partial"))
        self.assertEqual((kv["published"], kv["total"]), ("false", "1"))
        self.assertFalse((self.state / "ratchet.log").exists())
        kv, _, _ = self.run_pub(write_run(self.root / "f", "a" * 40, "complete", [("passed", "A")]), update=False)
        self.assertEqual(kv["published"], "false")
        self.assertFalse((self.state / "status.json").exists())

    def test_missing_results_dir(self):
        kv, summ, _ = self.run_pub(self.root / "nope")
        self.assertEqual((kv["status"], kv["published"]), ("missing", "false"))
        self.assertIn("No results", summ)

    def test_gate_rules_over_iteration_runs(self):
        all_pass = [("passed", f"S{i}") for i in range(publish.TOTAL)]
        for n in (1, 2):
            kv, summ, _ = self.run_pub(write_run(self.root / f"r{n}", "c" * 40, "complete", all_pass))
        self.assertIn("informational): conformance-70: READY | conformance-100: READY", summ)
        self.assertIn("Policy gates (qualifying RC runs only; GitHub runs never qualify): conformance-70: not yet", summ)
        self.assertEqual(json.loads((self.state / "badge.json").read_text())["color"], "brightgreen")

    def test_flaky_regression_passes_on_retry(self):
        a, b = "A [Conformance]", "B [Conformance]"
        self.run_pub(write_run(self.root / "r1", "a" * 40, "complete", [("passed", a), ("passed", b)]))
        r2 = write_run(self.root / "r2", "b" * 40, "complete", [("failed", a), ("passed", b)])
        write_retry(r2, {a: "passed"})
        kv, summ, issue = self.run_pub(r2)
        self.assertEqual((kv["regressions"], kv["flaky"], kv["regressed"]), ("0", "1", "false"))
        self.assertEqual(issue, "")
        self.assertIn("Flaky (failed once", summ)
        self.assertIn("[retry: passed]", summ)
        # The counted result is the main run (1/462), but the baseline keeps the flake as passed ...
        self.assertEqual(json.loads((self.state / "badge.json").read_text())["message"], "1/462")
        self.assertIn(f"passed\ts00\t3\t{a}\tflaky:", (self.state / "last-full-results.tsv").read_text())
        line = (self.state / "ratchet.log").read_text().splitlines()[-1].split("\t")
        self.assertEqual((line[3], line[-1]), ("regressions=0", "flaky=1"))
        st = json.loads((self.state / "status.json").read_text())
        self.assertEqual(st["latest"]["flaky"], [a])
        # ... so a later real (twice-failed) failure is still a regression.
        r3 = write_run(self.root / "r3", "c" * 40, "complete", [("failed", a), ("passed", b)])
        write_retry(r3, {a: "failed"})
        kv, _, issue = self.run_pub(r3)
        self.assertEqual((kv["regressions"], kv["flaky"], kv["regressed"]), ("1", "0", "true"))
        self.assertIn("confirmed regression", issue)

    def test_confirmed_regression_reported_once_then_tracked_by_issue(self):
        a = "A [Conformance]"
        self.run_pub(write_run(self.root / "r1", "a" * 40, "complete", [("passed", a)]))
        r2 = write_run(self.root / "r2", "b" * 40, "complete", [("failed", a)])
        write_retry(r2, {a: "failed"})
        kv, _, _ = self.run_pub(r2)
        self.assertEqual(kv["regressed"], "true")
        self.assertEqual(json.loads((self.state / "badge.json").read_text())["message"], "0/462")
        self.assertIn(f"failed\ts00\t3\t{a}", (self.state / "last-full-results.tsv").read_text())
        r3 = write_run(self.root / "r3", "c" * 40, "complete", [("failed", a)])
        write_retry(r3, {a: "failed"})
        kv, summ, _ = self.run_pub(r3)
        self.assertEqual(kv["regressed"], "false")  # residual failure: the open issue tracks it
        self.assertIn("[retry: failed]", summ)

    def test_unretried_or_skipped_retry_counts_as_confirmed(self):
        a = "A [Conformance]"
        self.run_pub(write_run(self.root / "r1", "a" * 40, "complete", [("passed", a)]))
        r2 = write_run(self.root / "r2", "b" * 40, "complete", [("failed", a)])
        write_retry(r2, {a: "skipped"})
        kv, _, _ = self.run_pub(r2)
        self.assertEqual((kv["regressions"], kv["flaky"], kv["regressed"]), ("1", "0", "true"))

    def test_harness_ledger_regression_without_baseline(self):
        a = "A [Conformance]"
        r1 = write_run(self.root / "r1", "a" * 40, "complete", [("failed", a)])
        (r1 / "diff.txt").write_text(f"# vs none\nREGRESSION\ts00\t{a}\tboom\n")
        kv, summ, issue = self.run_pub(r1)
        self.assertEqual((kv["regressions"], kv["regressed"]), ("1", "true"))
        self.assertIn("conformance/ledger.toml only", summ)
        self.assertIn(a, issue)

    def test_gates_py_reads_lines_with_flaky_field(self):
        all_pass = [("passed", f"S{i}") for i in range(publish.TOTAL)]
        self.run_pub(write_run(self.root / "r1", "c" * 40, "complete", all_pass))
        runs = publish.iteration_runs(self.state / "ratchet.log")
        self.assertEqual([(r["pass"], r["reg"]) for r in runs], [(publish.TOTAL, 0)])
        self.assertEqual(publish.load_gates().load_runs(str(self.state)), [])  # never qualifying


if __name__ == "__main__":
    unittest.main()
