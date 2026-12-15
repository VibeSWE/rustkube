"""Offline F-300 S6 checks. Run with python3 -m unittest tools/f300-device-plugin-e2e/test_unit.py.

Only the standard library is required. No root privileges, live cgroups, loop devices or gRPC.
"""

import contextlib
import errno
import io
import json
import os
from pathlib import Path
import stat
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, call, patch

if __package__:
    from . import device_probe as probe, e2e
else:
    import device_probe as probe
    import e2e

UID = "11111111-2222-3333-4444-555555555555"
CID = "k0123456789abcdef-0"
PID = 8127
OBSERVER = 8321
INSTANCE = "rk-managed-7964-0123456789abcdef0123456789abcdef"
LEAF = f"/rk-f294/rustkube/{INSTANCE}/pod-{UID}/ctr-{CID}"
TARGET = f"0::{LEAF}\n"
A = ("/dev/loop2", 7, 2)
B = ("/dev/loop3", 7, 3)
DEVICES = [(*A, e2e.MARK_A), (*B, e2e.MARK_B)]


class Attribution(unittest.TestCase):
    """Simulate the host view, including distinct membership before and after migration."""

    def setUp(self):
        self.target = TARGET
        self.before = f"{PID}\n"
        self.after = f"{PID}\n{OBSERVER}\n"
        self.migrated = False
        self.backing = {2: "/work/a.img", 3: "/work/b.img"}
        self.baseline = ["OK", "OK"]
        self.measured = ["OK", "EPERM"]

    def read(self, path):
        key = str(path)
        if key == f"/proc/{PID}/cgroup":
            return self.target
        if key == "/proc/self/cgroup":
            return TARGET if self.migrated else "0::/runner\n"
        if key == f"/sys/fs/cgroup{LEAF}/cgroup.procs":
            return self.after if self.migrated else self.before
        for minor, backing in self.backing.items():
            if key == f"/sys/dev/block/7:{minor}/loop/backing_file":
                return backing + "\n"
        self.fail(f"unexpected read of {key}")

    def move(self, path, data):
        self.assertEqual(str(path), f"/sys/fs/cgroup{LEAF}/cgroup.procs")
        self.assertEqual(data, str(OBSERVER))
        self.assertFalse(self.migrated)
        self.migrated = True

    def observe(self, uid=UID, cid=CID):
        def node(dev):
            minor = {A[0]: 2, B[0]: 3}[dev]
            return SimpleNamespace(st_mode=stat.S_IFBLK, st_rdev=os.makedev(7, minor))

        def check(dev, marker):
            results = self.measured if self.migrated else self.baseline
            return results[{A[0]: 0, B[0]: 1}[dev]]

        with (patch.object(Path, "read_text", autospec=True, side_effect=self.read),
              patch.object(Path, "write_text", autospec=True, side_effect=self.move),
              patch.object(probe, "os", wraps=os) as host,
              patch.object(probe, "check_open", side_effect=check) as opened,
              contextlib.redirect_stdout(io.StringIO())):
            host.getpid.return_value = OBSERVER
            host.lstat.side_effect = node
            host.path.samefile.side_effect = lambda actual, expected: Path(actual) == expected
            probe.observe(e2e.f294.CG_BASE, PID, uid, cid, "/work", DEVICES)
            return opened.call_args_list

    def test_same_devices_and_markers_on_both_sides(self):
        self.assertEqual(self.observe(), [call(A[0], e2e.MARK_A.encode()),
                                          call(B[0], e2e.MARK_B.encode())] * 2)
        self.assertTrue(self.migrated)

    def test_wrong_pod_or_container(self):
        for params in ({"uid": UID + "0"}, {"cid": CID + "0"}):
            with self.subTest(params=params), self.assertRaisesRegex(RuntimeError, "wrong leaf"):
                self.observe(**params)
            self.assertFalse(self.migrated)

    def test_wrong_parent_or_instance(self):
        for target in (TARGET.replace("rk-f294", "other"), TARGET.replace(INSTANCE + "/", ""),
                       TARGET.replace(INSTANCE, "rk-managed-1-bad")):
            self.target = target
            with self.subTest(target=target), self.assertRaisesRegex(RuntimeError, "wrong leaf"):
                self.observe()
            self.assertFalse(self.migrated)

    def test_wrong_payload_pid(self):
        self.before = f"{PID}0\n"
        with self.assertRaisesRegex(RuntimeError, "container process not in the leaf"):
            self.observe()
        self.assertFalse(self.migrated)

    def test_lost_payload_or_observer(self):
        for remaining in (OBSERVER, PID):
            self.migrated = False
            self.after = f"{remaining}\n"
            with self.subTest(remaining=remaining), self.assertRaisesRegex(RuntimeError, "lost"):
                self.observe()

    def test_unrelated_backing_file(self):
        self.backing[3] = "/work/foreign.img"
        with self.assertRaisesRegex(RuntimeError, "foreign loop device"):
            self.observe()
        self.assertFalse(self.migrated)

    def test_baseline_requires_both_reads(self):
        for pair in (["EPERM", "OK"], ["OK", "EPERM"]):
            self.baseline = pair
            with self.subTest(pair=pair), self.assertRaisesRegex(RuntimeError, "baseline read"):
                self.observe()
            self.assertFalse(self.migrated)

    def test_only_allowed_a_and_eperm_b_pass(self):
        for pair in (["EPERM", "EPERM"], ["OK", "EACCES"], ["OK", "OK"], ["OK", "ENOENT"]):
            self.migrated = False
            self.measured = pair
            with self.subTest(pair=pair), self.assertRaisesRegex(RuntimeError, "expected A=OK"):
                self.observe()


class DeviceRead(unittest.TestCase):
    def test_open_errno_is_preserved(self):
        for code in (errno.EPERM, errno.EACCES, errno.ENOENT):
            with self.subTest(code=code), patch.object(probe, "os") as host:
                host.open.side_effect = OSError(code, "open")
                self.assertEqual(probe.check_open(B[0], b"B"), errno.errorcode[code])
                host.read.assert_not_called()

    def test_read_error_or_wrong_marker_closes_fd_and_fails(self):
        for outcome, error in ((PermissionError(errno.EPERM, "read"), PermissionError),
                               (b"A", RuntimeError)):
            with self.subTest(outcome=outcome), patch.object(probe, "os") as host:
                host.open.return_value = 9
                host.read.side_effect = [outcome]
                with self.assertRaises(error):
                    probe.check_open(B[0], b"B")
                host.close.assert_called_once_with(9)


class ObserverResult(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.log = Path(work.name, "rt.log")
        self.start = f"RK rt started id={CID} pid={PID} applied=devices\n"
        self.log.write_text(self.start)
        venue = SimpleNamespace(work=work.name, rt_log=self.log)
        venue.tail = e2e.f294.Venue.tail.__get__(venue)
        self.fixture = e2e.E2E(venue, None)
        self.output = f"F300 observer leaf={LEAF} pid={PID} A=OK B=EPERM\n"

    def check(self, run):
        with patch.object(subprocess, "run", run), contextlib.redirect_stdout(io.StringIO()):
            return self.fixture.device_policy(UID, CID, A, B)

    def test_exact_payload_and_devices_passed_to_child(self):
        run = Mock(return_value=subprocess.CompletedProcess([], 0, self.output, ""))
        self.assertEqual(self.check(run), [])
        args = json.loads(run.call_args.args[0][-1])
        self.assertEqual(args, [e2e.f294.CG_BASE, PID, UID, CID, self.fixture.v.work,
                                [list(dev) for dev in DEVICES]])
        self.assertGreater(run.call_args.kwargs["timeout"], 0)

    def test_missing_ambiguous_or_wrong_start_never_launches(self):
        for lines in ("", self.start * 2, self.start.replace(CID, CID + "0")):
            self.log.write_text(lines)
            run = Mock()
            with self.subTest(lines=lines):
                self.assertTrue(self.check(run))
                run.assert_not_called()

    def test_incomplete_mismatched_or_failed_output(self):
        for code, output in ((0, ""), (0, self.output.replace(str(PID), "99")),
                             (0, self.output.replace("EPERM", "EACCES")), (1, self.output)):
            with self.subTest(code=code, output=output):
                self.assertTrue(self.check(Mock(return_value=subprocess.CompletedProcess(
                    [], code, output, "error"))))

    def test_timeout_or_exec_error(self):
        for error in (subprocess.TimeoutExpired("observer", 15), OSError("exec")):
            with self.subTest(error=error):
                self.assertTrue(self.check(Mock(side_effect=error)))


if __name__ == "__main__":
    unittest.main()
