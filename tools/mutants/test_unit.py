#!/usr/bin/env python3
"""Unit tests for tools/mutants/ratchet.py and the committed baseline.

Run: python3 -m unittest tools/mutants/test_unit.py
"""
import json
import os
import re
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import ratchet  # noqa: E402

BASELINE = os.path.join(HERE, "baseline.json")
A = "crates/rk-x/src/lib.rs:10:5: replace allow -> bool with true"
B = "crates/rk-x/src/lib.rs:20:9: replace == with != in check"


def shard(root, crate, idx, caught=(), missed=(), timeout=(), total=None):
    out = os.path.join(root, f"{crate}--{idx}", "mutants.out")
    os.makedirs(out)
    for name, rows in (("caught.txt", caught), ("missed.txt", missed), ("timeout.txt", timeout)):
        with open(os.path.join(out, name), "w", encoding="utf-8") as f:
            f.writelines(r + "\n" for r in rows)
    n = len(caught) + len(missed) + len(timeout)
    outcomes = [{"scenario": "Baseline"}] + [{"scenario": {"Mutant": {}}}] * n
    with open(os.path.join(out, "outcomes.json"), "w", encoding="utf-8") as f:
        json.dump({"total_mutants": n if total is None else total, "outcomes": outcomes}, f)


def base(missed, shards=2):
    return {
        "schema": 1,
        "cargo_mutants": "27.1.0",
        "crates": {"rk-x": {"shards": shards, "caught": 0, "missed": len(missed), "timeout": 0,
                            "unviable": 0, "missed_mutants": [ratchet.normalize(m) for m in missed]}},
    }


class RatchetTest(unittest.TestCase):
    def test_normalize_drops_line_and_column(self):
        self.assertEqual(ratchet.normalize(A), "crates/rk-x/src/lib.rs: replace allow -> bool with true")

    def test_plan_expands_shards(self):
        self.assertEqual(ratchet.plan(base([A], shards=3), None),
                         [{"crate": "rk-x", "shard": i, "shards": 3} for i in range(3)])
        self.assertEqual(ratchet.plan(base([A]), ["rk-y"]), [])

    def test_same_or_fewer_survivors_pass(self):
        with tempfile.TemporaryDirectory() as d:
            shard(d, "rk-x", 0, caught=["c"], missed=[A.replace(":10:5", ":11:5")])
            shard(d, "rk-x", 1, caught=["c"])
            worse, _ = ratchet.check(base([A]), ratchet.collect(d))
            self.assertEqual(worse, 0)
            worse, lines = ratchet.check(base([A, B]), ratchet.collect(d))
            self.assertEqual(worse, 0)
            self.assertIn("fewer survivors", lines[-1])

    def test_more_survivors_fail_and_name_the_new_one(self):
        with tempfile.TemporaryDirectory() as d:
            shard(d, "rk-x", 0, missed=[A])
            shard(d, "rk-x", 1, missed=[B])
            worse, lines = ratchet.check(base([A]), ratchet.collect(d))
            self.assertEqual(worse, 1)
            self.assertIn("replace == with != in check", lines[-1])

    def test_missing_crate_fails(self):
        with tempfile.TemporaryDirectory() as d:
            worse, _ = ratchet.check(base([A]), ratchet.collect(d))
            self.assertEqual(worse, 1)

    def test_timeouts_are_not_ratcheted(self):
        with tempfile.TemporaryDirectory() as d:
            shard(d, "rk-x", 0, timeout=["t1", "t2"])
            shard(d, "rk-x", 1)
            self.assertEqual(ratchet.check(base([]), ratchet.collect(d))[0], 0)

    def test_update_skips_partial_runs(self):
        with tempfile.TemporaryDirectory() as d:
            shard(d, "rk-x", 0, caught=["c"], total=5)  # cut short by the time box
            shard(d, "rk-x", 1)
            old = base([A, B])
            self.assertEqual(ratchet.update(old, ratchet.collect(d))["crates"]["rk-x"], old["crates"]["rk-x"])

    def test_update_records_complete_runs(self):
        with tempfile.TemporaryDirectory() as d:
            shard(d, "rk-x", 0, caught=["c", "d"], missed=[B])
            shard(d, "rk-x", 1, caught=["e"])
            new = ratchet.update(base([A, B]), ratchet.collect(d))["crates"]["rk-x"]
            self.assertEqual((new["caught"], new["missed"]), (3, 1))
            self.assertEqual(new["missed_mutants"], [ratchet.normalize(B)])

    def test_diff_gate(self):
        with tempfile.TemporaryDirectory() as d:
            shard(d, "pr", 0, caught=["c"])
            self.assertEqual(ratchet.diff_gate(d)[0], 0)
            shard(d, "pr", 1, missed=[A])
            self.assertEqual(ratchet.diff_gate(d)[0], 1)


class CommittedBaselineTest(unittest.TestCase):
    def test_baseline_loads_and_plans(self):
        b = ratchet.load_baseline(BASELINE)
        jobs = ratchet.plan(b, None)
        self.assertTrue(jobs)
        self.assertLessEqual(max(j["shards"] for j in jobs), 32)

    def test_baseline_survivors_are_normalized_and_sorted(self):
        b = ratchet.load_baseline(BASELINE)
        for crate, e in b["crates"].items():
            self.assertEqual(e["missed_mutants"], sorted(e["missed_mutants"]), crate)
            for m in e["missed_mutants"]:
                self.assertEqual(m, ratchet.normalize(m), m)
                self.assertTrue(m.startswith(f"crates/{crate}/"), m)

    def test_workflow_pr_paths_match_the_baseline_crates(self):
        b = ratchet.load_baseline(BASELINE)
        wf = os.path.join(HERE, "..", "..", ".github", "workflows", "mutants.yml")
        with open(wf, encoding="utf-8") as f:
            paths = re.findall(r'^\s+- "crates/([a-z0-9-]+)/src/\*\*"$', f.read(), re.M)
        self.assertEqual(sorted(paths), sorted(b["crates"]))


if __name__ == "__main__":
    unittest.main()
