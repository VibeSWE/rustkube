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
            moved = self.base / "orig-moved"
            replacement = self.base / "replacement"
            replacement.mkdir()
            (replacement / "precious").write_text("keep")
            os.rename(orig_path, moved)
            os.symlink(replacement, orig_path)
            with self.assertRaises(mod.GateError):
                wd.cleanup()
            self.assertEqual((replacement / "precious").read_text(), "keep")
            os.unlink(orig_path)
        finally:
            wd.close()

    def test_replacement_before_writes_and_server_start_keeps_replacement_untouched(self):
        """Astra R2 P1-11: replacing the run directory or a pinned subdir after
        preparation and BEFORE logs, server startup, outside sentinel, or
        report writes fails closed and leaves the replacement untouched."""
        parent = self.base / "parent"
        parent.mkdir()
        standin = self.base / "standin.sh"
        standin.write_text("#!/bin/sh\nexit 0\n")
        os.chmod(standin, 0o755)
        fake_kubectl = self.base / "kubectl.sh"
        fake_kubectl.write_text("#!/bin/sh\nexit 0\n")
        os.chmod(fake_kubectl, 0o755)

        wd = mod.prepare_work_dir(parent)
        try:
            orig_path = wd.path
            moved = self.base / "moved-run"
            replacement = self.base / "replacement"
            replacement.mkdir()
            (replacement / "precious").write_text("must stay untouched\n")
            before = mod.snapshot_tree(replacement)

            os.rename(orig_path, moved)
            os.symlink(replacement, orig_path)

            with self.assertRaises(mod.GateError):
                wd.write_report({"status": "PASS", "checks": []})
            with self.assertRaises(mod.GateError):
                wd.open_log("server-1.log")
            with self.assertRaises(mod.GateError):
                wd.write_outside_file("sentinel", b"x")
            srv = mod.Server(standin, wd)
            with self.assertRaises(mod.GateError):
                srv.start()
            with self.assertRaises(mod.GateError):
                mod.run_gate(standin, fake_kubectl, wd)

            self.assertEqual(mod.snapshot_tree(replacement), before)
            self.assertEqual((replacement / "precious").read_text(), "must stay untouched\n")
            os.unlink(orig_path)
        finally:
            wd.close()

        # Replacing a pinned subdirectory (e.g. `logs`) after preparation also
        # fails closed before opening a log file.
        wd2 = mod.prepare_work_dir(parent)
        try:
            sub_replacement = self.base / "sub-replacement"
            sub_replacement.mkdir()
            (sub_replacement / "keep").write_text("ok")
            before2 = mod.snapshot_tree(sub_replacement)
            os.rename(wd2.log_dir, self.base / "moved-logs")
            os.symlink(sub_replacement, wd2.log_dir)
            with self.assertRaises(mod.GateError):
                wd2.open_log("server-1.log")
            self.assertEqual(mod.snapshot_tree(sub_replacement), before2)
            os.unlink(wd2.log_dir)
        finally:
            wd2.close()

        # World-writable non-sticky parent directory is refused up front.
        unsafe_parent = self.base / "world-writable"
        unsafe_parent.mkdir()
        os.chmod(unsafe_parent, 0o777)
        if stat.S_IMODE(os.lstat(unsafe_parent).st_mode) & 0o002:
            with self.assertRaises(mod.GateError):
                mod.prepare_work_dir(unsafe_parent)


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

    def test_sigterm_during_restart_stop_escalates_and_kills_process_group(self):
        """Astra R2 P1-12: SIGTERM arriving while `Server.stop` is waiting
        during a restart stop on a child that ignores SIGTERM (requiring
        SIGKILL escalation) must NOT orphan the server or its process group,
        and `report.json` must record failure."""
        with tempfile.TemporaryDirectory() as td:
            base = pathlib.Path(td)
            leader_pid_file = base / "leader.pid"
            grandchild_pid_file = base / "grandchild.pid"
            in_stop_file = base / "in-stop.flag"
            work_parent = base / "work"
            work_parent.mkdir()

            # Stand-in server: creates admin.kubeconfig, spawns a grandchild in
            # the same process group, and refuses to exit on SIGTERM (touching
            # `in_stop_file` instead) so SIGKILL escalation is required.
            standin = base / "stubborn-server.py"
            standin.write_text(
                "#!/usr/bin/env python3\n"
                "import os, pathlib, signal, subprocess, sys, time\n"
                "data_dir = pathlib.Path(sys.argv[sys.argv.index('--data-dir') + 1])\n"
                "(data_dir / 'admin.kubeconfig').write_text('fake-kubeconfig\\n')\n"
                "gc = subprocess.Popen([sys.executable, '-c', 'import signal, time; signal.signal(signal.SIGTERM, signal.SIG_IGN); time.sleep(300)'])\n"
                f"pathlib.Path({str(grandchild_pid_file)!r}).write_text(str(gc.pid))\n"
                f"pathlib.Path({str(leader_pid_file)!r}).write_text(str(os.getpid()))\n"
                "def _ignore_term(*_):\n"
                f"    pathlib.Path({str(in_stop_file)!r}).write_text('stopped')\n"
                "signal.signal(signal.SIGTERM, _ignore_term)\n"
                "while True:\n"
                "    time.sleep(0.1)\n"
            )
            os.chmod(standin, 0o755)

            # Fake kubectl: answers /readyz, version, and apply so run_gate
            # reaches the first check (which triggers a restart stop).
            fake_kubectl = base / "fake-kubectl.py"
            fake_kubectl.write_text(
                "#!/usr/bin/env python3\n"
                "import json, sys\n"
                "args = sys.argv[1:]\n"
                "if '/readyz' in args:\n"
                "    print('ok')\n"
                "    sys.exit(0)\n"
                "if 'version' in args:\n"
                f"    print(json.dumps({{'clientVersion': {{'gitVersion': {mod.KUBECTL_VERSION!r}}}}}))\n"
                "    sys.exit(0)\n"
                "sys.exit(0)\n"
            )
            os.chmod(fake_kubectl, 0o755)

            # Wrapper that runs the real `test_csi_local.main()` with the first
            # check triggering a restart `self.server.stop()`.
            runner = base / "run-restart-stop.py"
            runner.write_text(
                "#!/usr/bin/env python3\n"
                "import sys\n"
                f"sys.path.insert(0, {str(TOOLS_DIR)!r})\n"
                "import test_csi_local as mod\n"
                "def _trigger_restart_stop(self):\n"
                "    self.server.stop()\n"
                "    return 'stopped'\n"
                "mod.Gate.check_served = _trigger_restart_stop\n"
                "sys.exit(mod.main())\n"
            )
            os.chmod(runner, 0o755)

            proc = subprocess.Popen(
                [
                    sys.executable,
                    str(runner),
                    "--server-bin",
                    str(standin),
                    "--kubectl-bin",
                    str(fake_kubectl),
                    "--work-dir",
                    str(work_parent),
                    "--stop-timeout",
                    "1.5",
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            leader_pid = None
            grandchild_pid = None
            try:
                # Wait until the gate has entered the restart `Server.stop()`
                # and delivered SIGTERM to the stubborn server.
                deadline = time.monotonic() + 15.0
                while not in_stop_file.is_file():
                    if proc.poll() is not None:
                        out, err = proc.communicate()
                        self.fail(
                            f"gate exited before entering restart stop (rc={proc.returncode}): "
                            f"stdout={out} stderr={err}"
                        )
                    if time.monotonic() > deadline:
                        self.fail("timed out waiting for gate to enter restart Server.stop()")
                    time.sleep(0.01)

                leader_pid = int(leader_pid_file.read_text().strip())
                grandchild_pid = int(grandchild_pid_file.read_text().strip())

                # Cancel the gate with SIGTERM right in the middle of Server.stop()!
                proc.send_signal(signal.SIGTERM)
                stdout, stderr = proc.communicate(timeout=15.0)
                self.assertNotEqual(
                    proc.returncode,
                    0,
                    f"expected FAIL exit code; stdout={stdout} stderr={stderr}",
                )

                # Both leader AND grandchild AND entire process group MUST be gone.
                for label, pid in (("leader", leader_pid), ("grandchild", grandchild_pid)):
                    gone = False
                    for _ in range(40):
                        try:
                            os.kill(pid, 0)
                        except ProcessLookupError:
                            gone = True
                            break
                        time.sleep(0.05)
                    self.assertTrue(gone, f"{label} pid {pid} survived SIGTERM during restart stop")

                pg_gone = False
                for _ in range(40):
                    try:
                        os.killpg(leader_pid, 0)
                    except ProcessLookupError:
                        pg_gone = True
                        break
                    time.sleep(0.05)
                self.assertTrue(pg_gone, f"process group {leader_pid} survived teardown")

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
                for pid in (leader_pid, grandchild_pid):
                    if pid is not None:
                        try:
                            os.kill(pid, signal.SIGKILL)
                        except ProcessLookupError:
                            pass


if __name__ == "__main__":
    unittest.main()
