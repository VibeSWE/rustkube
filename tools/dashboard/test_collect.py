#!/usr/bin/env python3
"""Unit tests for the dashboard collector (stdlib unittest, no network)."""
from __future__ import annotations

import importlib.util
import pathlib
import unittest

HERE = pathlib.Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location("dashboard_collect", HERE / "collect.py")
assert _spec is not None and _spec.loader is not None
collect = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(collect)


def run(n: int, conclusion: str = "success") -> dict:
    return {
        "id": n,
        "name": f"run {n}",
        "run_number": n,
        "event": "push",
        "status": "completed",
        "conclusion": conclusion,
        "head_branch": "main",
        "head_sha": "a" * 40,
        "created_at": "2026-01-01T00:00:00Z",
        "updated_at": "2026-01-01T00:10:00Z",
        "html_url": f"https://example.invalid/{n}",
        "ignored": "noise",
    }


class CollectTests(unittest.TestCase):
    def test_workflows_exist_and_are_listed_once(self) -> None:
        files = [file for file, _ in collect.WORKFLOWS]
        self.assertEqual(len(files), len(set(files)))
        for file in files:
            self.assertTrue((HERE.parents[1] / ".github" / "workflows" / file).is_file(), file)
        self.assertLessEqual({"storage-e2e.yml", "kubectl-test-cmd.yml", "clusterloader2.yml", "lb-proof.yml",
                              "conformance-proof.yml"}, set(files))

    def test_latest_first_and_noise_dropped(self) -> None:
        calls: list[str] = []

        def fetch(url: str, token: str | None) -> dict:
            calls.append(url)
            if "conformance-status" in url:
                return {"schema": 1, "latest": {"pass": 3, "total": 467}, "last_complete": None}
            if "raft-evidence" in url:
                return {"schema": 1, "suites": {"raft-dst": {"passed": True}}}
            return {"workflow_runs": [run(2), run(1, "failure")]}

        data = collect.collect("o/r", "t", fetch=fetch)
        first = data["workflows"][0]
        self.assertEqual(first["latest"]["run_number"], 2)
        self.assertEqual([r["run_number"] for r in first["runs"]], [2, 1])
        self.assertNotIn("ignored", first["latest"])
        self.assertEqual(data["conformance"]["latest"]["pass"], 3)
        self.assertTrue(data["raft_evidence"]["suites"]["raft-dst"]["passed"])
        self.assertEqual(len(calls), len(collect.WORKFLOWS) + 2)

    def test_one_failure_does_not_hide_the_rest(self) -> None:
        def fetch(url: str, token: str | None) -> dict:
            if "ci.yml" in url:
                raise OSError("rate limited")
            if "conformance-status" in url or "raft-evidence" in url:
                raise OSError("no branch yet")
            return {"workflow_runs": []}

        data = collect.collect("o/r", None, fetch=fetch)
        self.assertIn("rate limited", data["workflows"][0]["error"])
        self.assertIsNone(data["workflows"][1]["error"])
        self.assertIsNone(data["conformance"])
        self.assertIn("no branch yet", data["conformance_error"])
        self.assertIsNone(data["raft_evidence"])

    def test_empty_workflow_has_no_latest(self) -> None:
        data = collect.collect("o/r", None, fetch=lambda url, token: {"workflow_runs": []})
        self.assertTrue(all(w["latest"] is None for w in data["workflows"]))


if __name__ == "__main__":
    unittest.main()
