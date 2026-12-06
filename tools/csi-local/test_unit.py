#!/usr/bin/env python3
"""Offline unit tests for tools/csi-local/test_csi_local.py.

Run under `python3`, `python3 -O` and `python3 -OO`: the gate uses
`expect()`, never `assert`, so optimisation must not change any outcome.
"""

from __future__ import annotations

import json
import os
import pathlib
import signal
import stat
import subprocess
import sys
import tempfile
import time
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
        omitted = mod.pvc("c-def", None)
        self.assertNotIn("storageClassName", omitted["spec"])
        optout = mod.pvc("c-empty", "")
        self.assertEqual(optout["spec"]["storageClassName"], "")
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


class WorkDirSafetyTest(unittest.TestCase):
    """Astra R1 P1-13: pre-existing `--work-dir` is never rmtree'd, symlinks
    are refused, per-run dir is exclusive `0700` and identity-checked."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = pathlib.Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_preexisting_work_dir_preserved_and_private_subdir_cleaned(self):
        existing = self.base / "caller-dir"
        existing.mkdir()
        keep = existing / "preexisting.txt"
        keep.write_text("must never be deleted\n")

        wd = mod.prepare_work_dir(existing)
        try:
            self.assertEqual(wd.path.parent, existing)
            self.assertNotEqual(wd.path, existing)
            mode = stat.S_IMODE(os.lstat(wd.path).st_mode)
            self.assertEqual(mode, 0o700)
            self.assertTrue(keep.is_file())
            (wd.path / "nested").mkdir()
            (wd.path / "nested" / "file.txt").write_text("temp\n")
            wd.cleanup()
            self.assertFalse(wd.path.exists())
            self.assertTrue(existing.is_dir())
            self.assertEqual(keep.read_text(), "must never be deleted\n")
        finally:
            wd.close()

    def test_refuses_symlink_work_dir_and_regular_file(self):
        target = self.base / "target"
        target.mkdir()
        (target / "keep").write_text("ok")
        link = self.base / "link-work"
        os.symlink(target, link)
        with self.assertRaises(mod.GateError):
            mod.prepare_work_dir(link)
        self.assertEqual(list(target.iterdir()), [target / "keep"])

        reg = self.base / "not-a-dir"
        reg.write_text("hi")
        with self.assertRaises(mod.GateError):
            mod.prepare_work_dir(reg)

    def test_cleanup_refuses_swapped_run_dir_identity(self):
        parent = self.base / "parent"
        parent.mkdir()
        wd = mod.prepare_work_dir(parent)
        try:
            orig_path = wd.path
            replacement = self.base / "replacement"
            replacement.mkdir()
            (replacement / "precious").write_text("keep")
            os.rmdir(orig_path)
            os.symlink(replacement, orig_path)
            with self.assertRaises(mod.GateError):
                wd.cleanup()
            self.assertEqual((replacement / "precious").read_text(), "keep")
            os.unlink(orig_path)
        finally:
            wd.close()


class SignalLifecycleTest(unittest.TestCase):
    """Astra R1 P1-14: SIGTERM routes cancellation through `finally` teardown,
    stops the spawned server process group cleanly, and fails the verdict."""

    def test_sigterm_stops_standin_child_and_fails_verdict(self):
        with tempfile.TemporaryDirectory() as td:
            base = pathlib.Path(td)
            pid_file = base / "child.pid"
            work_parent = base / "work"
            work_parent.mkdir()

            standin = base / "standin-server.py"
            standin.write_text(
                "#!/usr/bin/env python3\n"
                "import os, signal, sys, time\n"
                f"open({str(pid_file)!r}, 'w').write(str(os.getpid()))\n"
                "signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))\n"
                "while True:\n"
                "    time.sleep(0.1)\n"
            )
            os.chmod(standin, 0o755)

            fake_kubectl = base / "fake-kubectl.sh"
            fake_kubectl.write_text("#!/bin/sh\nexit 1\n")
            os.chmod(fake_kubectl, 0o755)

            proc = subprocess.Popen(
                [
                    sys.executable,
                    str(TOOLS_DIR / "test_csi_local.py"),
                    "--server-bin",
                    str(standin),
                    "--kubectl-bin",
                    str(fake_kubectl),
                    "--work-dir",
                    str(work_parent),
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            try:
                # Wait until the harness spawns the stand-in child in its own session.
                deadline = time.monotonic() + 10.0
                while not pid_file.is_file() or not pid_file.read_text().strip():
                    self.assertIsNone(proc.poll(), "harness exited before spawning child")
                    if time.monotonic() > deadline:
                        self.fail("timed out waiting for stand-in child PID")
                    time.sleep(0.05)
                child_pid = int(pid_file.read_text().strip())

                # Send SIGTERM to the harness and wait for clean teardown.
                proc.send_signal(signal.SIGTERM)
                stdout, stderr = proc.communicate(timeout=15.0)
                self.assertNotEqual(proc.returncode, 0, f"expected FAIL exit code; stdout={stdout} stderr={stderr}")

                # Stand-in child must be gone (no orphaned process group).
                gone = False
                for _ in range(40):
                    try:
                        os.kill(child_pid, 0)
                    except ProcessLookupError:
                        gone = True
                        break
                    time.sleep(0.05)
                self.assertTrue(gone, f"stand-in child {child_pid} survived SIGTERM teardown")

                # Report written in the private per-run subdir records FAIL + signal.
                runs = [p for p in work_parent.iterdir() if p.is_dir()]
                self.assertEqual(len(runs), 1, f"expected one run dir in {work_parent}: {runs}")
                report = json.loads((runs[0] / "report.json").read_text())
                self.assertEqual(report["status"], "FAIL")
                self.assertTrue(
                    any(c.get("check") == "signal" and "SIGTERM" in c.get("detail", "") for c in report["checks"]),
                    f"missing signal failure in report: {report}",
                )
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait()


if __name__ == "__main__":
    unittest.main()
