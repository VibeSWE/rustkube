"""Unit tests for approve_serving_csr.py (python3 -m unittest discover -s tools/overlay-routed)."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "two-node-cluster"))

import test_unit as tu  # noqa: E402  (fixture builders of the two-node harness)

SCRIPT = HERE / "approve_serving_csr.py"


def run(items: list[dict]) -> tuple[int, str, dict | None]:
    with tempfile.TemporaryDirectory() as d:
        out = Path(d) / "payload.json"
        p = subprocess.run(
            [sys.executable, "-I", str(SCRIPT), "rkw", "10.78.2.11", str(out)],
            input=json.dumps({"items": items}), capture_output=True, text=True, check=False,
        )
        return p.returncode, p.stdout.strip(), json.loads(out.read_text()) if out.exists() else None


class ApproveServingCsr(unittest.TestCase):
    def test_a_matching_pending_csr_gets_a_uid_and_rv_bound_approval(self):
        rc, name, payload = run([tu.serving_csr_item("node-serving-rkw-1", "rkw", "10.78.2.11", uid="u-9", rv="77")])
        self.assertEqual((rc, name), (0, "node-serving-rkw-1"))
        self.assertEqual((payload["metadata"]["uid"], payload["metadata"]["resourceVersion"]), ("u-9", "77"))
        self.assertEqual(payload["status"]["conditions"][-1]["type"], "Approved")

    def test_nothing_pending_is_exit_3_and_writes_nothing(self):
        approved = tu.serving_csr_item("old", "rkw", "10.78.2.11")
        approved["status"] = {"conditions": [{"type": "Approved", "status": "True"}]}
        other = tu.serving_csr_item("other", "rkv", "10.78.1.11")
        self.assertEqual(run([approved, other]), (3, "", None))

    def test_wrong_sans_are_refused_and_never_approved(self):
        for kw in ({"ips": ["10.78.1.11"]}, {"dns": ["evil.example"]}, {"cns": ["system:node:rkv"]}):
            with self.subTest(kw=kw):
                rc, name, payload = run([tu.serving_csr_item("bad", "rkw", "10.78.2.11", **kw)])
                self.assertEqual((rc, name, payload), (1, "", None))


if __name__ == "__main__":
    unittest.main()
