#!/usr/bin/env python3
"""Unit tests for the quick-start gate (no root, no cluster): python3 tools/quickstart-gate/test_unit.py"""

import pathlib
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import run  # noqa: E402


class ReadmeBlock(unittest.TestCase):
    def test_repo_readme_matches_the_gate(self):
        cmds = run.readme_commands((run.REPO / "README.md").read_text())
        self.assertEqual(run.readme_problems(cmds), [], cmds)

    def test_extracts_commands_and_drops_fences_and_comments(self):
        text = ("intro\n<!-- quickstart:begin (checked) -->\n```sh\n# install\n"
                "sudo apt-get install -y x   # note\nsudo rustkube server\n```\n<!-- quickstart:end -->\nafter")
        self.assertEqual(run.readme_commands(text), ["sudo apt-get install -y x   # note", "sudo rustkube server"])

    def test_missing_block_or_flagged_server_line_is_a_problem(self):
        self.assertTrue(run.readme_problems(run.readme_commands("no block here")))
        self.assertTrue(run.readme_problems(["sudo rustkube server --mode single-node"]))
        self.assertEqual(run.readme_problems(["sudo ./rustkube server"]), [])


class NextLine(unittest.TestCase):
    def test_matches_server_hint(self):
        m = run.NEXT_LINE.match("next: export KUBECONFIG=/var/lib/rustkube/admin.kubeconfig && kubectl get nodes")
        self.assertIsNotNone(m)
        self.assertEqual(m.group(1), "/var/lib/rustkube/admin.kubeconfig")


class Verdict(unittest.TestCase):
    FULL = {"server_ready": 3.0, "node_ready": 6.0, "pod_running": 20.0, "dns_ok": 25.0}

    def test_within_budget_passes(self):
        ok, msg = run.verdict(self.FULL, 180)
        self.assertTrue(ok, msg)

    def test_over_budget_fails(self):
        ok, msg = run.verdict(self.FULL, 10)
        self.assertFalse(ok)
        self.assertIn("budget", msg)

    def test_missing_phase_fails(self):
        partial = {k: v for k, v in self.FULL.items() if k != "dns_ok"}
        ok, msg = run.verdict(partial, 180)
        self.assertFalse(ok)
        self.assertIn("dns_ok", msg)


class HostGuard(unittest.TestCase):
    def test_flags_foreign_paths_and_processes(self):
        with tempfile.TemporaryDirectory() as d:
            root = pathlib.Path(d)
            (root / "k3s").mkdir()
            proc = root / "proc"
            for pid, comm in (("10", "bash"), ("11", "k3s-server"), ("12", "containerd")):
                (proc / pid).mkdir(parents=True)
                (proc / pid / "comm").write_text(comm + "\n")
            found = run.foreign_host(paths=(str(root / "k3s"), str(root / "absent")), proc=proc)
            self.assertEqual(len(found), 3, found)
            self.assertFalse(any("bash" in f for f in found))

    def test_clean_host_is_empty(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(run.foreign_host(paths=(), proc=pathlib.Path(d)), [])


if __name__ == "__main__":
    unittest.main()
