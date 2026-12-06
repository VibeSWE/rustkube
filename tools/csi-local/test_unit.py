#!/usr/bin/env python3
"""Offline unit tests for tools/csi-local/test_csi_local.py.

Run under `python3`, `python3 -O` and `python3 -OO`: the gate uses
`expect()`, never `assert`, so optimisation must not change any outcome.
"""

from __future__ import annotations

import os
import pathlib
import sys
import tempfile
import unittest

TOOLS_DIR = pathlib.Path(__file__).resolve().parent
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

import test_csi_local as mod  # noqa: E402

UID = "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0"


class ExpectTest(unittest.TestCase):
    def test_expect_raises_even_when_optimised(self):
        with self.assertRaises(mod.GateError):
            mod.expect(False, "boom")
        mod.expect(True, "fine")

    def test_runs_under_the_requested_optimisation(self):
        # Documents which mode this run covers; `-O`/`-OO` set this to 1/2.
        self.assertIn(sys.flags.optimize, (0, 1, 2))


class VolumeNameTest(unittest.TestCase):
    def test_pvc_uid(self):
        self.assertEqual(mod.volume_name(UID), f"pvc-{UID}")

    def test_rejects_non_uuid(self):
        for bad in ("", "../x", UID.upper(), UID + "/..", "pvc-" + UID):
            with self.assertRaises(mod.GateError, msg=bad):
                mod.volume_name(bad)


class ContainmentTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = pathlib.Path(self.tmp.name)
        self.root = self.base / "volumes"
        self.root.mkdir()
        self.outside = self.base / "outside"
        self.outside.mkdir()

    def tearDown(self):
        self.tmp.cleanup()

    def test_real_directory_is_contained(self):
        d = self.root / "pvc-a"
        d.mkdir()
        self.assertTrue(mod.is_contained(self.root, d))

    def test_root_itself_and_missing(self):
        self.assertFalse(mod.is_contained(self.root, self.root))
        self.assertFalse(mod.is_contained(self.root, self.root / "missing"))

    def test_symlink_escape(self):
        link = self.root / "pvc-link"
        os.symlink(self.outside, link)
        self.assertFalse(mod.is_contained(self.root, link))

    def test_symlink_to_sibling_inside_root(self):
        real = self.root / "pvc-real"
        real.mkdir()
        os.symlink(real, self.root / "pvc-alias")
        self.assertFalse(mod.is_contained(self.root, self.root / "pvc-alias"))

    def test_traversal(self):
        self.assertFalse(mod.is_contained(self.root, self.root / ".." / "outside"))
        self.assertFalse(mod.is_contained(self.root, self.outside))

    def test_file_is_not_a_volume(self):
        f = self.root / "pvc-file"
        f.write_text("x")
        self.assertFalse(mod.is_contained(self.root, f))

    def test_snapshot_tree_detects_changes(self):
        (self.outside / "a").write_text("1")
        before = mod.snapshot_tree(self.outside)
        self.assertEqual(before, mod.snapshot_tree(self.outside))
        (self.outside / "b").write_text("2")
        self.assertNotEqual(before, mod.snapshot_tree(self.outside))

    def test_snapshot_tree_does_not_follow_links(self):
        (self.root / "deep").mkdir()
        (self.root / "deep" / "f").write_text("x")
        os.symlink(self.root, self.outside / "loop")
        tree = mod.snapshot_tree(self.outside)
        self.assertEqual(tree["loop"].split(":")[0], "l")
        self.assertNotIn("loop/deep", tree)


class ManifestTest(unittest.TestCase):
    def test_storage_class(self):
        sc = mod.storage_class("x", mod.DRIVER, "Immediate", "Retain", {"a": "b"})
        self.assertEqual(sc["provisioner"], "local.csi.rustkube.io")
        self.assertEqual(sc["reclaimPolicy"], "Retain")
        self.assertEqual(sc["volumeBindingMode"], "Immediate")
        self.assertEqual(sc["parameters"], {"a": "b"})
        self.assertNotIn("parameters", mod.storage_class("y", mod.DRIVER, "Immediate", "Delete"))

    def test_pvc_and_pod(self):
        c = mod.pvc("c", "local-path")
        self.assertEqual(c["metadata"]["namespace"], mod.NS)
        self.assertEqual(c["spec"]["storageClassName"], "local-path")
        self.assertEqual(c["spec"]["resources"]["requests"]["storage"], "16Mi")
        p = mod.consumer_pod("p", "c")
        self.assertEqual(p["spec"]["volumes"][0]["persistentVolumeClaim"]["claimName"], "c")
        self.assertNotIn("nodeName", p["spec"])

    def test_forged_pv_is_released_delete(self):
        pv = mod.forged_pv("f", "../../outside")
        self.assertEqual(pv["spec"]["csi"]["volumeHandle"], "../../outside")
        self.assertEqual(pv["spec"]["persistentVolumeReclaimPolicy"], "Delete")
        self.assertEqual(pv["metadata"]["annotations"][mod.PROVISIONED_BY], mod.DRIVER)
        self.assertNotEqual(pv["metadata"]["name"], pv["spec"]["csi"]["volumeHandle"])

    def test_node_affinity_hosts(self):
        pv = {
            "spec": {
                "nodeAffinity": {
                    "required": {
                        "nodeSelectorTerms": [
                            {"matchExpressions": [{"key": "kubernetes.io/hostname", "operator": "In", "values": ["n1"]}]},
                            {"matchExpressions": [{"key": "zone", "operator": "In", "values": ["z"]}]},
                        ]
                    }
                }
            }
        }
        self.assertEqual(mod.node_affinity_hosts(pv), ["n1"])
        self.assertEqual(mod.node_affinity_hosts({"spec": {}}), [])

    def test_events_with(self):
        doc = {
            "items": [
                {"involvedObject": {"name": "a"}, "reason": "ProvisioningFailed"},
                {"involvedObject": {"name": "a"}, "reason": "ProvisioningSucceeded"},
                {"involvedObject": {"name": "b"}, "reason": "ProvisioningFailed"},
            ]
        }
        self.assertEqual(len(mod.events_with(doc, "a", "ProvisioningFailed")), 1)
        self.assertEqual(mod.events_with({}, "a", "X"), [])

    def test_server_argv(self):
        argv = mod.server_argv(pathlib.Path("/bin/rk"), pathlib.Path("/d"), 1234)
        self.assertEqual(argv[:3], ["/bin/rk", "server", "--single-node"])
        for flag in ("--fake-runtime", "--no-proxy", "--no-metrics", "--allow-volatile-wal"):
            self.assertIn(flag, argv)
        self.assertEqual(argv[argv.index("--bind-addr") + 1], "127.0.0.1:1234")
        self.assertEqual(argv[argv.index("--node-name") + 1], mod.NODE)


class WaitForTest(unittest.TestCase):
    def test_returns_first_truthy(self):
        seq = iter([None, 0, "ok"])
        self.assertEqual(mod.wait_for("x", lambda: next(seq), timeout=5, interval=0), "ok")

    def test_times_out_with_last_error(self):
        def fail():
            raise mod.GateError("nope")

        with self.assertRaises(mod.GateError) as cm:
            mod.wait_for("thing", fail, timeout=0.05, interval=0.01)
        self.assertIn("thing", str(cm.exception))
        self.assertIn("nope", str(cm.exception))


if __name__ == "__main__":
    unittest.main()
