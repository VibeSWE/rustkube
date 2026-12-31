import copy
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import charts
import continuity as c


class Migration(unittest.TestCase):
    def setUp(self):
        self.rows = {}
        for resource, kind in c.RESOURCES.items():
            obj = {"kind": kind, "metadata": {"name": "private-name", "uid": "original-uid"},
                   "spec": {"value": "private-value"}, "status": {"phase": "Bound",
                   "conditions": [{"type": name, "status": "True"} for name in ("Ready", "Established")],
                   "storedVersions": ["v1"]}}
            self.rows[resource] = {"items": [obj]}

    def capture(self, profile="k3s"):
        return c.capture(profile, self.rows.__getitem__)

    def test_cutover_and_rollback(self):
        for profile in ("k3s", "kubeadm"):
            initial = self.capture(profile)
            self.assertNotIn("private-", json.dumps(initial))
            self.assertNotIn("original-uid", json.dumps(initial))
            for row in self.rows.values():
                row["items"][0]["metadata"]["resourceVersion"] = "100"
            self.assertEqual(c.compare(initial, self.capture(profile)), {})
            changed = copy.deepcopy(self.rows)
            for resource in c.RESOURCES:
                obj = self.rows[resource]["items"][0]
                obj["metadata"]["uid"] = "recreated"
                obj["spec"]["value"] = "changed"
                delta = c.compare(initial, self.capture(profile))
                self.assertEqual(delta, {resource: dict(recreated=1, changed=1, missing=0, added=0)})
                self.rows = copy.deepcopy(changed)
            self.assertEqual(c.compare(initial, self.capture(profile)), {})

    def test_partial_or_unready(self):
        for bad in ({"metadata": {"continue": "more"}, "items": []}, {"items": []},
                    {"items": self.rows["nodes"]["items"] * 2}):
            with patch.dict(self.rows, nodes=bad), self.assertRaises(ValueError):
                self.capture()
        with self.assertRaises(ValueError):
            c.compare(self.capture(), self.capture("kubeadm"))
        self.rows["nodes"]["items"][0]["status"]["conditions"] = []
        with self.assertRaises(ValueError):
            self.capture()

    def test_removed_and_new_driver(self):
        old = self.capture()
        self.rows["csidrivers.storage.k8s.io"]["items"][0]["metadata"]["name"] = "another"
        delta = c.compare(old, self.capture())["csidrivers.storage.k8s.io"]
        self.assertEqual((delta["missing"], delta["added"]), (1, 1))

    def test_crd_storage_version(self):
        before = self.capture()
        key = "customresourcedefinitions.apiextensions.k8s.io"
        self.rows[key]["items"][0]["status"]["storedVersions"].append("v2")
        self.assertEqual(c.compare(before, self.capture())[key]["changed"], 1)


class Charts(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.args = SimpleNamespace(cache=Path(tmp.name), fetch=False, kubeconfig=Path("lab"), values=None, upgrade_values=None)
        self.calls = []
        self.revision = 0
        self.fail = None
        self.entry = {"sha256": hashlib.sha256(b"archive").hexdigest(), "version": "1.0.0"}
        (self.args.cache / "example.tgz").write_bytes(b"archive")

    def invoke(self, action, *params):
        self.calls.append(action)
        if action == self.fail:
            raise subprocess.CalledProcessError(1, "private-error")
        if action == "template":
            return b"kind: Deployment"
        if action == "status":
            self.revision += 1
            return json.dumps(dict(version=self.revision, info={"status": "deployed"}))
        if action == "get":
            return b"kind: Deployment"
        if action == "list":
            return "[]"

    def exercise(self):
        with patch.dict(charts.CATALOG, example=self.entry):
            return charts.exercise("example", self.args, self.invoke)

    def test_catalog(self):
        self.assertEqual(len(charts.CATALOG), 25)
        for pin in charts.CATALOG.values():
            self.assertRegex(pin["sha256"], "^[a-f0-9]{64}$")
            self.assertTrue(pin["url"].startswith("https://"))

    def test_lifecycle(self):
        self.assertTrue(self.exercise()["passed"])
        self.assertEqual(self.calls, ["template", "install", "status", "get", "upgrade", "status", "get",
                                     "rollback", "status", "get", "uninstall", "list"])

    def test_unchanged_upgrade(self):
        self.args.upgrade_values = Path("values.yaml")
        self.assertEqual(self.exercise()["failed_step"], "upgrade")
        self.assertIn("uninstall", self.calls)

    def test_wrong_rollback_manifest(self):
        invoke = self.invoke
        self.invoke = lambda cmd, *params: (b"drift" if cmd == "get" and self.revision == 3
                                            else invoke(cmd, *params))
        self.assertEqual(self.exercise()["failed_step"], "rollback")
        self.assertIn("uninstall", self.calls)

    def test_cleanup_after_failure(self):
        self.fail = "upgrade"
        result = self.exercise()
        self.assertEqual(result["failed_step"], self.fail)
        self.assertFalse(result["passed"])
        self.assertEqual(self.calls[-2:], ["uninstall", "list"])
        self.assertNotIn("private-error", json.dumps(result))

    def test_reject_drift(self):
        self.entry["sha256"] = "0" * 64
        self.assertFalse(self.exercise()["passed"])
        self.assertFalse(self.calls)

    def test_render_only(self):
        self.args.kubeconfig = None
        self.assertEqual(self.exercise()["steps"], ["render"])
        self.assertEqual(self.calls, ["template"])

    def test_wrong_revision(self):
        self.revision = 1
        self.assertFalse(self.exercise()["passed"])
        self.assertNotIn("upgrade", self.calls)


if __name__ == "__main__":
    unittest.main()
