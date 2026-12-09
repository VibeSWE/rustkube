#!/usr/bin/env python3
"""Unit + mock-server tests of the shared release-server driver `rk_release.py`
(imported by the three gates' `--self-test`). Run: python3 -m unittest
tools/kubectl-logs/test_rk_release_unit.py (also under PYTHONOPTIMIZE=1)."""

from __future__ import annotations

import argparse
import contextlib
import dataclasses
import errno
import io
import json
import os
import pathlib
import shutil
import signal
import struct
import subprocess
import sys
import tarfile
import tempfile
import textwrap
import threading
import time
import unittest
from typing import Any
from unittest import mock

HERE = pathlib.Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import rk_release as rk  # noqa: E402
import rk_release_testlib as tl  # noqa: E402

PINNED = ("1.36", "1.37", "1.38")
REPO = HERE.parent.parent


def textwrap_dedent(text: str) -> str:
    return textwrap.dedent(text).lstrip("\n")


def assert_gone(tc: unittest.TestCase, pid: int, what: str, timeout: float = 10.0) -> None:
    """`pid` exits (gone, or a zombie awaiting its reaper) within `timeout`."""
    deadline = time.monotonic() + timeout
    info = rk.read_proc(pid)
    while info is not None and info.state not in ("Z", "X") and time.monotonic() < deadline:
        time.sleep(0.05)
        info = rk.read_proc(pid)
    tc.assertTrue(info is None or info.state in ("Z", "X"), f"{what} (pid {pid}) still running: {info}")


def stat_is_dir(st: os.stat_result) -> bool:
    import stat as stat_mod

    return stat_mod.S_ISDIR(st.st_mode)


def kill_quiet(pid: int) -> None:
    with contextlib.suppress(ProcessLookupError, PermissionError):
        os.kill(pid, signal.SIGKILL)


def parse(argv: list[str]) -> argparse.Namespace:
    ap = argparse.ArgumentParser()
    rk.add_common_args(ap, "/tmp/x")
    return ap.parse_args(argv)


class TmpCase(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix="rk-release-unit-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)


# ---------------------------------------------------------------------------


class LibCliTests(unittest.TestCase):
    def test_slots(self) -> None:
        self.assertEqual(rk.resolve_slots("", PINNED), list(PINNED))
        self.assertEqual(rk.resolve_slots("1.38, 1.36", PINNED), ["1.38", "1.36"])
        for bad in ("1.35", "1.36,1.36", "1.36,,1.37"):
            with self.assertRaises(rk.GateError, msg=bad):
                rk.resolve_slots(bad, PINNED)

    def test_pinned_slots_are_the_milestone_matrix(self) -> None:
        self.assertEqual(sorted(rk.skew_install.load_versions()["kubectl"]), list(PINNED))

    def test_modes_exclusive_and_default_fake(self) -> None:
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            parse(["--fake-runtime", "--node-local"])
        self.assertEqual(rk.resolve_mode(parse(["--bin-dir", "x"])), rk.MODE_FAKE)
        self.assertEqual(rk.resolve_mode(parse(["--node-local", "--bin-dir", "x"])), rk.MODE_REAL)

    def test_validate(self) -> None:
        self.assertTrue(rk.validate_args(parse([])))
        self.assertEqual(rk.validate_args(parse(["--self-test"])), [])
        self.assertEqual(rk.validate_args(parse(["--bin-dir", "b"])), [])
        self.assertTrue(rk.validate_args(parse(["--bin-dir", "b", "--cni-bin-dir", "c"])))
        self.assertTrue(rk.validate_args(parse(["--bin-dir", "b", "--busybox", "c"])))
        self.assertEqual(rk.validate_args(parse(["--node-local", "--bin-dir", "b", "--cni-bin-dir", "c"])), [])
        self.assertEqual(rk.validate_args(parse(["--node-local", "--bin-dir", "b", "--node-ip", "10.0.0.7"])), [])
        self.assertTrue(rk.validate_args(parse(["--node-local", "--bin-dir", "b", "--node-ip", "127.0.0.1"])))
        self.assertTrue(rk.validate_args(parse(["--bin-dir", "b", "--node-ip", "10.0.0.7"])))

    def test_missing_bins(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            p = pathlib.Path(d)
            self.assertEqual(rk.missing_bins(p, rk.MODE_FAKE), [str(p / rk.SERVER_BIN)])
            tl.fake_bin_dir(p)
            self.assertEqual(rk.missing_bins(p, rk.MODE_FAKE), [])
            self.assertEqual(len(rk.missing_bins(p, rk.MODE_REAL)), 3)
            tl.fake_bin_dir(p, rk.MODE_REAL)
            self.assertEqual(rk.missing_bins(p, rk.MODE_REAL), [])


class LibArgvTests(unittest.TestCase):
    BIN = pathlib.Path("/opt/rk")
    DATA = pathlib.Path("/w/run/data")

    def test_fake(self) -> None:
        argv = rk.server_argv(self.BIN, self.DATA, api_port=6443, metrics_port=10260, mode=rk.MODE_FAKE)
        self.assertEqual(argv, [
            "/opt/rk/rustkube-server-single", "server", "--single-node", "--data-dir", "/w/run/data",
            "--bind-addr", "127.0.0.1:6443", "--advertise-host", "127.0.0.1", "--metrics-bind-addr", "127.0.0.1:10260",
            "--node-name", rk.NODE_NAME, "--node-ip", "127.0.0.1", "--wal-fdatasync", "--allow-volatile-wal",
            "--fake-runtime", "--no-proxy",
        ])  # fmt: skip

    def test_real(self) -> None:
        real = rk.RealNodeArgs(pathlib.Path("/run/rkkr-a/rt.sock"), self.BIN, pathlib.Path("/sys/fs/cgroup/rkkr-b"),
                               pathlib.Path("/w/cni/net.d"), pathlib.Path("/w/cni-bin"), "127.0.0.1:5000", "10.0.0.7")  # fmt: skip
        argv = rk.server_argv(self.BIN, self.DATA, api_port=1, metrics_port=2, mode=rk.MODE_REAL, real=real)
        self.assertEqual(argv[0], "/opt/rk/rustkube-server-single")
        self.assertNotIn("--fake-runtime", argv)
        tail = argv[argv.index("--allow-volatile-wal") + 1 :]
        self.assertEqual(tail, [
            "--spawn-runtime", "--stop-runtime-on-exit", "--no-proxy", "--pod-cidr", rk.POD_CIDR, "--runtime-socket", "/run/rkkr-a/rt.sock",
            "--runtime-bin-dir", "/opt/rk", "--rt-cgroup-parent", "/sys/fs/cgroup/rkkr-b", "--cni-conf-dir", "/w/cni/net.d",
            "--cni-bin-dir", "/w/cni-bin", "--insecure-registry", "127.0.0.1:5000",
        ])  # fmt: skip
        # The real node advertises its routable IP (the node-proxy SSRF guard
        # refuses a loopback node address), never 127.0.0.1.
        self.assertEqual(argv[argv.index("--node-ip") + 1], "10.0.0.7")

    def test_real_refuses_a_loopback_node_ip(self) -> None:
        for bad in ("127.0.0.1", "169.254.1.1", "0.0.0.0", "::1", "nope"):
            real = rk.RealNodeArgs(pathlib.Path("/run/rkkr-a/rt.sock"), self.BIN, pathlib.Path("/sys/fs/cgroup/rkkr-b"),
                                   pathlib.Path("/w/cni/net.d"), pathlib.Path("/w/cni-bin"), "127.0.0.1:5000", bad)  # fmt: skip
            with self.subTest(bad=bad), self.assertRaises(rk.GateError):
                rk.server_argv(self.BIN, self.DATA, api_port=1, metrics_port=2, mode=rk.MODE_REAL, real=real)
        self.assertIsNone(rk.node_ip_problem("10.0.0.7"))
        self.assertIsNone(rk.node_ip_problem("192.168.1.20"))

    def test_rejects_inconsistent(self) -> None:
        with self.assertRaises(rk.GateError):
            rk.server_argv(self.BIN, self.DATA, api_port=1, metrics_port=2, mode=rk.MODE_REAL)
        with self.assertRaises(rk.GateError):
            rk.server_argv(self.BIN, self.DATA, api_port=1, metrics_port=1, mode=rk.MODE_FAKE)
        with self.assertRaises(rk.GateError):
            rk.server_argv(self.BIN, self.DATA, api_port=1, metrics_port=2, mode="other")


class FakeIpv4Sysctl:
    """A `/proc/sys/net/ipv4` tree whose writes model Linux
    `net/ipv4/devinet.c`: `ip_forward` and `conf/all/forwarding` are one value,
    and changing it runs `inet_forward_change` (`all.accept_redirects = !on`,
    `default.forwarding = on`, every interface's `forwarding = on`)."""

    def __init__(self, root: pathlib.Path, ifaces: dict[str, tuple[str, str]], fwd: str, all_redirects: str, dflt: tuple[str, str]) -> None:
        self.root = root
        #: Every `sysctl_write` the code under test made: (key, value).
        self.writes: list[tuple[str, str]] = []
        #: Called with the new `ip_forward` value on every change (LRO model).
        self.on_forward: Any = None
        (root / "conf").mkdir(parents=True)
        self.put("ip_forward", fwd)
        self.put("conf/all/forwarding", fwd)
        self.put("conf/all/accept_redirects", all_redirects)
        self.put("conf/default/forwarding", dflt[0])
        self.put("conf/default/accept_redirects", dflt[1])
        for name, (f, r) in ifaces.items():
            self.put(f"conf/{name}/forwarding", f)
            self.put(f"conf/{name}/accept_redirects", r)

    def put(self, key: str, value: str) -> None:
        path = self.root / key
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(value + "\n", encoding="utf-8")

    def get(self, key: str) -> str:
        return (self.root / key).read_text(encoding="utf-8").strip()

    def write(self, path: pathlib.Path, value: str) -> None:
        key = path.relative_to(self.root).as_posix()
        self.writes.append((key, value))
        if not path.parent.exists():
            raise FileNotFoundError(errno.ENOENT, "no such interface", str(path))
        if key not in ("ip_forward", "conf/all/forwarding"):
            self.put(key, value)
            return
        if self.get("ip_forward") == value:
            return  # devinet_sysctl_forward: no change, no side effect
        on = "1" if value != "0" else "0"
        self.put("ip_forward", on)
        self.put("conf/all/forwarding", on)
        self.put("conf/all/accept_redirects", "0" if on == "1" else "1")
        self.put("conf/default/forwarding", on)
        for d in (self.root / "conf").iterdir():
            if d.name not in ("all", "default"):
                self.put(f"conf/{d.name}/forwarding", on)
        if self.on_forward is not None:
            self.on_forward(on)

    def state(self) -> dict[str, str]:
        out = {"ip_forward": self.get("ip_forward")}
        for d in sorted((self.root / "conf").iterdir()):
            for knob in rk.FORWARD_COUPLED_KNOBS:
                out[f"conf/{d.name}/{knob}"] = self.get(f"conf/{d.name}/{knob}")
        return out


class FakeNet:
    """`/sys/class/net` plus an `ethtool` runner over per-interface LRO
    `(on, fixed)` state; `forward("1")` models `dev_disable_lro` on every
    device when `ip_forward` turns on. Records every `ethtool` call."""

    def __init__(self, root: pathlib.Path, lro: dict[str, tuple[bool, bool]]) -> None:
        self.root, self.lro = root, dict(lro)
        self.calls: list[tuple[str, ...]] = []
        self.installed = True
        #: Interfaces whose `ethtool -k` / `-K` fails (driver / permission).
        self.broken_probe: set[str] = set()
        self.broken_set: set[str] = set()
        #: Interfaces whose LRO is `off [requested on]` (requested bit kept).
        self.requested_on: set[str] = set()
        #: Interfaces whose `ethtool -K lro on` exits 0 yet changes nothing.
        self.ignores_set: set[str] = set()
        #: Current `ip_forward` and the LRO sets made while it was still on.
        self.forwarding = "0"
        self.set_while_forwarding: list[str] = []
        for name in ["lo", *lro]:
            (root / name).mkdir(parents=True, exist_ok=True)

    def forward(self, on: str) -> None:
        self.forwarding = on
        if on == "1":
            for name, (_lro, fixed) in self.lro.items():
                if not fixed:
                    self.lro[name] = (False, False)

    def ethtool(self, args: Any) -> tuple[int, str, str]:
        args = tuple(args)
        self.calls.append(args)
        if not self.installed:
            return 127, "", "ethtool not found"
        name = args[1]
        if name not in self.lro and name != "lo":
            return 1, "", f"Cannot get device features: No such device ({name})"
        if args[0] == "-k":
            if name in self.broken_probe:
                return 94, "", "Cannot get device feature names: Operation not supported"
            on, fixed = self.lro.get(name, (False, True))
            req = " [requested on]" if name in self.requested_on and not on and not fixed else ""
            line = f"large-receive-offload: {'on' if on else 'off'}{' [fixed]' if fixed else ''}{req}"
            return 0, f"Features for {name}:\nrx-checksumming: on\n{line}\nrx-vlan-filter: off [fixed]\n", ""
        if args[0] == "-K" and args[2:] == ("lro", "on"):
            if name in self.broken_set or self.lro[name][1]:
                return 1, "", "Could not change any device features"
            if self.forwarding == "1":
                self.set_while_forwarding.append(name)
            if name in self.ignores_set:
                return 0, "", ""
            self.lro[name] = (True, False)
            return 0, "", ""
        return 2, "", f"unexpected ethtool {args}"

    def sets(self) -> list[tuple[str, ...]]:
        return [c for c in self.calls if c[0] == "-K"]


class LibIpForwardTests(TmpCase):
    """`net.ipv4.ip_forward` is owned by the gate (the ptp CNI plugin enables
    it at ADD): it and every knob the kernel rewrites with it are restored to
    the recorded values at teardown, read back."""

    #: A hardened router-ish host: forwarding off globally, selectively on for
    #: `eth1`, redirects off everywhere.
    HARDENED = {"eth0": ("0", "0"), "eth1": ("1", "0"), "lo": ("0", "1")}

    def fake(self, fwd: str = "0", ifaces: dict[str, tuple[str, str]] | None = None) -> FakeIpv4Sysctl:
        return FakeIpv4Sysctl(self.tmp / "ipv4", self.HARDENED if ifaces is None else ifaces, fwd, "0", ("0", "0"))

    @contextlib.contextmanager
    def kernel(self, fake: FakeIpv4Sysctl, net: FakeNet | None = None):
        if net is None:  # every non-loopback interface: LRO off
            names = [d.name for d in (fake.root / "conf").iterdir() if d.name not in ("all", "default", "lo")]
            net = FakeNet(self.tmp / "net", {n: (False, False) for n in names})
        fake.on_forward = net.forward
        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.object(rk, "IPV4_SYSCTL", fake.root))
            stack.enter_context(mock.patch.object(rk, "sysctl_write", fake.write))
            stack.enter_context(mock.patch.object(rk, "SYS_CLASS_NET", net.root))
            stack.enter_context(mock.patch.object(rk, "ethtool", net.ethtool))
            yield

    def gate_setup(self, fake: FakeIpv4Sysctl) -> rk.RealNode:
        n = rk.RealNode.__new__(rk.RealNode)
        n.ip_forward_initial, n.ip_forward_set = None, False
        n.enable_ip_forward()
        return n

    def test_model_reproduces_inet_forward_change(self) -> None:
        fake = self.fake()
        with self.kernel(fake):
            rk.sysctl_write(fake.root / "ip_forward", "1")
            rk.sysctl_write(fake.root / "ip_forward", "0")
        st = fake.state()
        self.assertEqual(st["conf/all/accept_redirects"], "1")  # was hardened "0"
        self.assertEqual(st["conf/eth1/forwarding"], "0")  # was selectively "1"

    def test_snapshot_covers_every_coupled_knob(self) -> None:
        fake = self.fake()
        with self.kernel(fake):
            snap = rk.ipv4_forward_snapshot()
        self.assertEqual(snap, fake.state())
        self.assertEqual(len(snap), 1 + 2 * (2 + len(self.HARDENED)))

    def test_gate_owned_change_restores_every_affected_sysctl(self) -> None:
        fake = self.fake()
        before = fake.state()
        with self.kernel(fake):
            n = self.gate_setup(fake)
            self.assertNotEqual(fake.state(), before)  # the kernel side effect happened
            fake.put("conf/veth1234/forwarding", "1")  # a pod veth that is still up
            fake.put("conf/veth1234/accept_redirects", "1")
            res = n.ip_forward_step()
        self.assertIsNone(res)
        after = fake.state()
        self.assertEqual({k: v for k, v in after.items() if "veth1234" not in k}, before)

    def test_vanished_interface_is_skipped_others_verified(self) -> None:
        fake = self.fake()
        before = fake.state()
        with self.kernel(fake):
            n = self.gate_setup(fake)
            shutil.rmtree(fake.root / "conf" / "eth0")  # gone before teardown
            res = n.ip_forward_step()
        self.assertIsNone(res)
        self.assertEqual(fake.state(), {k: v for k, v in before.items() if "/eth0/" not in k})

    def test_already_on_is_untouched(self) -> None:
        fake = self.fake(fwd="1", ifaces={"eth0": ("1", "0")})
        before = fake.state()
        with self.kernel(fake):
            n = self.gate_setup(fake)
            self.assertFalse(n.ip_forward_set)
            self.assertIsNone(n.ip_forward_step())
        self.assertEqual(fake.state(), before)

    def test_foreign_change_fails_and_is_restored(self) -> None:
        fake = self.fake()
        before = fake.state()
        with self.kernel(fake):
            n = rk.RealNode.__new__(rk.RealNode)
            n.ip_forward_initial, n.ip_forward_set, n.lro_restore = rk.ipv4_forward_snapshot(), False, []
            rk.sysctl_write(fake.root / "ip_forward", "1")  # not the gate
            res = n.ip_forward_step()
        self.assertIn("not by the gate", res or "")
        self.assertEqual(fake.state(), before)

    def test_restore_that_does_not_stick_fails(self) -> None:
        fake = self.fake()
        real_write = fake.write

        def sticky(path: pathlib.Path, value: str) -> None:
            if path.name == "accept_redirects" and path.parent.name == "all" and value == "0":
                return  # e.g. a sysctl daemon / LSM refusing the hardened value
            real_write(path, value)

        with self.kernel(fake):
            n = self.gate_setup(fake)
            with mock.patch.object(rk, "sysctl_write", sticky):
                res = n.ip_forward_step()
        self.assertIn("net.ipv4.conf.all.accept_redirects", res or "")

    def test_already_on_external_hardening_is_never_reverted(self) -> None:
        """Astra R9 P1 #3: `ip_forward` already `1` -> the gate owns nothing; an
        external `eth0.accept_redirects` `1 -> 0` during the run survives a
        teardown that writes nothing (no sysctl, no ethtool)."""
        fake = self.fake(fwd="1", ifaces={"eth0": ("1", "1"), "eth1": ("1", "0")})
        net = FakeNet(self.tmp / "net", {"eth0": (True, False), "eth1": (False, False)})
        with self.kernel(fake, net):
            n = self.gate_setup(fake)
            self.assertFalse(n.ip_forward_set)
            self.assertIsNone(n.ip_forward_initial)
            self.assertEqual(n.lro_restore, [])
            fake.put("conf/eth0/accept_redirects", "0")  # concurrent host hardening
            self.assertIsNone(n.ip_forward_step())
        self.assertEqual(fake.writes, [])
        self.assertEqual(net.calls, [])
        self.assertEqual(fake.get("conf/eth0/accept_redirects"), "0")
        self.assertEqual(fake.get("ip_forward"), "1")
        self.assertEqual(net.lro["eth0"], (True, False))

    def test_lro_disabled_by_forwarding_is_restored(self) -> None:
        """Astra R9 P1 #4 (a)+(b): LRO `on` before the gate's `0 -> 1` is back
        `on` after `1 -> 0`; `off` and `on [fixed]` interfaces are never set."""
        fake = self.fake(ifaces={"eth0": ("0", "0"), "eth1": ("0", "0"), "eth2": ("0", "0"), "lo": ("0", "1")})
        net = FakeNet(self.tmp / "net", {"eth0": (True, False), "eth1": (False, False), "eth2": (True, True)})
        before = fake.state()
        with self.kernel(fake, net):
            n = self.gate_setup(fake)
            self.assertTrue(n.ip_forward_set)
            self.assertEqual(n.lro_restore, ["eth0"])
            self.assertEqual(net.lro["eth0"], (False, False))  # dev_disable_lro
            self.assertEqual(net.sets(), [])
            res = n.ip_forward_step()
        self.assertIsNone(res)
        self.assertEqual(fake.state(), before)
        self.assertEqual(net.lro, {"eth0": (True, False), "eth1": (False, False), "eth2": (True, True)})
        self.assertEqual(net.sets(), [("-K", "eth0", "lro", "on")])
        # LRO is restored only after `ip_forward` is back off.
        self.assertEqual(fake.writes[0], ("ip_forward", "1"))
        self.assertIn(("ip_forward", "0"), fake.writes)
        self.assertEqual(net.set_while_forwarding, [])

    def test_lro_restore_failure_fails_teardown(self) -> None:
        fake = self.fake(ifaces={"eth0": ("0", "0")})
        net = FakeNet(self.tmp / "net", {"eth0": (True, False)})
        with self.kernel(fake, net):
            n = self.gate_setup(fake)
            net.broken_set.add("eth0")
            res = n.ip_forward_step()
        self.assertIn("LRO of eth0 not restored", res or "")
        self.assertEqual(fake.get("ip_forward"), "0")

    def test_lro_set_that_does_not_stick_fails_teardown(self) -> None:
        """Astra R10 P1 #5: `ethtool -K eth0 lro on` exits 0 but the
        post-restore `ethtool -k eth0` read-back still reports `off`: teardown
        fails (the exit code alone is never trusted)."""
        fake = self.fake(ifaces={"eth0": ("0", "0")})
        net = FakeNet(self.tmp / "net", {"eth0": (True, False)})
        with self.kernel(fake, net):
            n = self.gate_setup(fake)
            net.ignores_set.add("eth0")
            res = n.ip_forward_step()
        self.assertEqual(net.sets(), [("-K", "eth0", "lro", "on")])
        self.assertEqual(net.lro["eth0"], (False, False))
        self.assertIn("LRO of eth0 not restored to on (reads (False, False))", res or "")
        self.assertEqual(fake.get("ip_forward"), "0")

    def test_failed_ip_forward_restore_skips_every_lro_set(self) -> None:
        """Astra R10 P1 #4: when restoring `ip_forward = 0` fails (denied) or
        does not stick (still `1`), no `ethtool -K` runs at all (forwarding
        would just disable LRO again) and teardown fails."""
        for case in ("denied", "stays-1"):
            with self.subTest(case=case):
                root = self.tmp / case
                fake = FakeIpv4Sysctl(root / "ipv4", {"eth0": ("0", "0"), "eth1": ("0", "0")}, "0", "0", ("0", "0"))
                net = FakeNet(root / "net", {"eth0": (True, False), "eth1": (True, False)})
                real_write = fake.write

                def blocked(path: pathlib.Path, value: str, case: str = case, fake: FakeIpv4Sysctl = fake, real_write: Any = real_write) -> None:
                    # `conf/all/forwarding` is the same kernel value as `ip_forward`.
                    if path.relative_to(fake.root).as_posix() in ("ip_forward", "conf/all/forwarding") and value == "0":
                        if case == "denied":
                            raise PermissionError(errno.EACCES, "Permission denied", str(path))
                        return  # e.g. an LSM / sysctl daemon keeping it on
                    real_write(path, value)

                with self.kernel(fake, net):
                    n = self.gate_setup(fake)
                    self.assertEqual(n.lro_restore, ["eth0", "eth1"])
                    with mock.patch.object(rk, "sysctl_write", blocked):
                        res = n.ip_forward_step()
                self.assertEqual(fake.get("ip_forward"), "1")
                self.assertEqual(net.sets(), [], "no ethtool -K while forwarding")
                self.assertEqual(net.set_while_forwarding, [])
                self.assertIn("LRO restore skipped", res or "")
                self.assertIn("net.ipv4.ip_forward", res or "")
                self.assertEqual(net.lro, {"eth0": (False, False), "eth1": (False, False)})

    def test_denied_ip_forward_write_skips_lro_even_when_read_back_is_0(self) -> None:
        """Astra R11 P1 #3: ONLY the `net.ipv4.ip_forward` write is denied
        (`EACCES`); the later `conf/all/forwarding` restore succeeds and resets
        the shared kernel value, so `ip_forward` reads back `"0"`. The failed
        `ip_forward` write alone still gates the LRO restore: zero `ethtool -K`
        calls and teardown fails (read-back `"0"` is never enough)."""
        fake = self.fake(ifaces={"eth0": ("0", "0"), "eth1": ("0", "0")})
        net = FakeNet(self.tmp / "net", {"eth0": (True, False), "eth1": (True, False)})
        real_write = fake.write

        def denied(path: pathlib.Path, value: str) -> None:
            if path.relative_to(fake.root).as_posix() == "ip_forward" and value == "0":
                raise PermissionError(errno.EACCES, "Permission denied", str(path))
            real_write(path, value)

        with self.kernel(fake, net):
            n = self.gate_setup(fake)
            self.assertEqual(n.lro_restore, ["eth0", "eth1"])
            with mock.patch.object(rk, "sysctl_write", denied):
                res = n.ip_forward_step()
        self.assertEqual(fake.get("ip_forward"), "0", "conf/all/forwarding reset the shared value")
        self.assertIn(("conf/all/forwarding", "0"), fake.writes)
        self.assertEqual(net.sets(), [], "no ethtool -K after a failed ip_forward write")
        self.assertIn("net.ipv4.ip_forward restore to '0' failed", res or "")
        self.assertIn("LRO restore skipped", res or "")
        self.assertEqual(net.lro, {"eth0": (False, False), "eth1": (False, False)})

    def test_lro_requested_on_fails_closed_before_ip_forward(self) -> None:
        """Astra R10 P1 #3: an interface whose LRO reads `off [requested on]`
        would have that requested bit cleared by `dev_disable_lro` on the
        `0 -> 1` flip: setup refuses before `ip_forward = 1` is written."""
        fake = self.fake(ifaces={"eth0": ("0", "0"), "eth1": ("0", "0")})
        net = FakeNet(self.tmp / "net", {"eth0": (True, False), "eth1": (False, False)})
        net.requested_on.add("eth1")
        before = fake.state()
        with self.kernel(fake, net):
            n = rk.RealNode.__new__(rk.RealNode)
            with self.assertRaises(rk.GateError) as ctx:
                n.enable_ip_forward()
            self.assertIsNone(n.ip_forward_step())
        msg = str(ctx.exception)
        self.assertIn("LRO of eth1 reads `off [requested on]`", msg)
        self.assertIn("refusing to enable net.ipv4.ip_forward", msg)
        self.assertIn("enable net.ipv4.ip_forward before the gate", msg)
        self.assertFalse(n.ip_forward_set)
        self.assertNotIn(("ip_forward", "1"), fake.writes)
        self.assertEqual(fake.writes, [])
        self.assertEqual(fake.state(), before)
        self.assertEqual(net.sets(), [])

    def test_lro_vanished_interface_is_skipped(self) -> None:
        fake = self.fake(ifaces={"eth0": ("0", "0")})
        net = FakeNet(self.tmp / "net", {"eth0": (True, False), "veth9": (True, False)})
        with self.kernel(fake, net):
            n = self.gate_setup(fake)
            self.assertEqual(n.lro_restore, ["eth0", "veth9"])
            shutil.rmtree(net.root / "veth9")
            del net.lro["veth9"]
            self.assertIsNone(n.ip_forward_step())
        self.assertEqual(net.sets(), [("-K", "eth0", "lro", "on")])

    def test_unprobeable_lro_fails_closed_before_ip_forward(self) -> None:
        """Astra R9 P1 #4 (c): an LRO state that cannot be probed (and so not
        verified or restored) -- driver error or no `ethtool` at all -- fails
        setup before `ip_forward = 1` is written; nothing is changed."""
        for case in ("probe", "missing"):
            with self.subTest(case=case):
                root = self.tmp / case
                fake = FakeIpv4Sysctl(root / "ipv4", {"eth0": ("0", "0"), "eth1": ("0", "0")}, "0", "0", ("0", "0"))
                net = FakeNet(root / "net", {"eth0": (False, False), "eth1": (True, False)})
                if case == "probe":
                    net.broken_probe.add("eth1")
                else:
                    net.installed = False
                before = fake.state()
                with self.kernel(fake, net):
                    n = rk.RealNode.__new__(rk.RealNode)
                    with self.assertRaises(rk.GateError) as ctx:
                        n.enable_ip_forward()
                    self.assertIsNone(n.ip_forward_step())
                self.assertIn("refusing to enable net.ipv4.ip_forward", str(ctx.exception))
                self.assertFalse(n.ip_forward_set)
                self.assertEqual(fake.writes, [])
                self.assertEqual(fake.state(), before)
                self.assertEqual(net.sets(), [])
                self.assertEqual(net.lro["eth1"], (True, False))

    def test_lro_state_parsing(self) -> None:
        self.assertEqual(rk.lro_state("large-receive-offload: on\n"), (True, False))
        self.assertEqual(rk.lro_state("\tlarge-receive-offload: off [fixed]\n"), (False, True))
        self.assertEqual(rk.lro_state("large-receive-offload: on [fixed]"), (True, True))
        self.assertEqual(rk.lro_state("large-receive-offload: off [requested on]"), (False, False))
        self.assertTrue(rk.lro_requested_on("\tlarge-receive-offload: off [requested on]\n"))
        self.assertFalse(rk.lro_requested_on("large-receive-offload: off [fixed] [requested on]"))
        self.assertFalse(rk.lro_requested_on("large-receive-offload: on [requested off]"))
        self.assertFalse(rk.lro_requested_on("large-receive-offload: off\nrx-checksumming: off [requested on]"))
        self.assertFalse(rk.lro_requested_on("large-receive-offload: on\n"))
        self.assertIsNone(rk.lro_state("rx-checksumming: on\n"))
        self.assertIsNone(rk.lro_state("large-receive-offload: maybe"))


class LibVerdictTests(unittest.TestCase):
    def r(self, *statuses: str) -> list[rk.CheckResult]:
        return [rk.CheckResult(f"c{i}", s, "") for i, s in enumerate(statuses)]

    def v(self, mode: str, results: list[rk.CheckResult], teardown: list[str], full: bool = True, na_ok: bool = True) -> str:
        """Verdict with an inventory of exactly `results` (N/A allowlisted iff `na_ok`)."""
        req = {r.name: (rk.ROW_NA_ONLY if r.status == rk.NOT_APPLICABLE and na_ok else rk.ROW_REAL_ONLY) for r in results}
        return rk.verdict(mode, results, teardown, required=req, full_matrix=full)

    def test_fake_never_pass(self) -> None:
        self.assertEqual(self.v(rk.MODE_FAKE, self.r(rk.PASS, rk.PASS), []), rk.VERDICT_PREFLIGHT)
        self.assertEqual(self.v(rk.MODE_FAKE, self.r(rk.PASS, rk.NOT_VERIFIED), []), rk.VERDICT_PREFLIGHT)
        self.assertEqual(self.v(rk.MODE_FAKE, self.r(rk.PASS, rk.FAIL), []), rk.VERDICT_FAIL)

    def test_real(self) -> None:
        self.assertEqual(self.v(rk.MODE_REAL, self.r(rk.PASS, rk.PASS), []), rk.VERDICT_PASS)
        self.assertEqual(self.v(rk.MODE_REAL, self.r(rk.PASS, rk.NOT_VERIFIED), []), rk.VERDICT_FAIL)
        self.assertEqual(self.v(rk.MODE_REAL, self.r(rk.PASS), ["leaked mount"]), rk.VERDICT_FAIL)
        self.assertEqual(rk.verdict(rk.MODE_REAL, [], [], required={}, full_matrix=True), rk.VERDICT_FAIL)
        self.assertEqual(self.v(rk.MODE_REAL, self.r(rk.PASS, "WEIRD"), []), rk.VERDICT_FAIL)

    def test_not_applicable_never_passes(self) -> None:
        self.assertEqual(self.v(rk.MODE_REAL, self.r(rk.PASS, rk.NOT_APPLICABLE), []), rk.VERDICT_PASS)
        self.assertEqual(self.v(rk.MODE_REAL, self.r(rk.NOT_APPLICABLE), []), rk.VERDICT_FAIL)
        self.assertEqual(self.v(rk.MODE_FAKE, self.r(rk.NOT_APPLICABLE, rk.NOT_VERIFIED), []), rk.VERDICT_FAIL)
        self.assertEqual(self.v(rk.MODE_FAKE, self.r(rk.PASS, rk.NOT_APPLICABLE), []), rk.VERDICT_PREFLIGHT)
        self.assertEqual(self.v(rk.MODE_REAL, self.r(rk.PASS, rk.NOT_APPLICABLE, rk.NOT_VERIFIED), []), rk.VERDICT_FAIL)
        # N/A on a row that is NOT allowlisted fails the inventory (P1-1).
        self.assertEqual(self.v(rk.MODE_REAL, self.r(rk.PASS, rk.NOT_APPLICABLE), [], na_ok=False), rk.VERDICT_FAIL)

    # -- P1-1: full matrix + required-row inventory ---------------------------

    def rows(self, required: rk.RequiredRows, mode: str = rk.MODE_REAL) -> list[rk.CheckResult]:
        """Every required row, with the best status it may have in `mode`."""
        out = []
        for name, allowed in required.items():
            st = rk.NOT_APPLICABLE if allowed == rk.ROW_NA_ONLY else (rk.NOT_VERIFIED if mode == rk.MODE_FAKE and rk.NOT_VERIFIED in allowed else rk.PASS)
            out.append(rk.CheckResult(name, st, ""))
        return out

    def test_full_matrix_required_for_pass(self) -> None:
        self.assertEqual(rk.REQUIRED_KUBECTL_SLOTS, PINNED)
        self.assertTrue(rk.is_full_matrix(list(PINNED)))
        self.assertTrue(rk.is_full_matrix(["1.38", "1.36", "1.37"]))
        for partial in (["1.38"], ["1.36", "1.37"], ["1.36", "1.37", "1.37"], []):
            self.assertFalse(rk.is_full_matrix(partial), partial)
        req = StubSuite.required_rows(list(PINNED))
        self.assertEqual(rk.verdict(rk.MODE_REAL, self.rows(req), [], required=req, full_matrix=True), rk.VERDICT_PASS)
        # `--node-local --kubectl 1.38`: every row of that slot passes -> PARTIAL-PASS, never PASS.
        req38 = StubSuite.required_rows(["1.38"])
        got = rk.verdict(rk.MODE_REAL, self.rows(req38), [], required=req38, full_matrix=rk.is_full_matrix(["1.38"]))
        self.assertEqual(got, rk.VERDICT_PARTIAL)
        self.assertFalse(rk.counts_for_gate(got))
        self.assertTrue(rk.counts_for_gate(rk.VERDICT_PASS))
        for v in (rk.VERDICT_PREFLIGHT, rk.VERDICT_FAIL, rk.VERDICT_PARTIAL):
            self.assertFalse(rk.counts_for_gate(v), v)

    def test_single_setup_row_never_passes(self) -> None:
        req = StubSuite.required_rows(list(PINNED))
        only_setup = [rk.CheckResult("setup", rk.PASS, "")]
        self.assertEqual(rk.verdict(rk.MODE_REAL, only_setup, [], required=req, full_matrix=True), rk.VERDICT_FAIL)
        self.assertIn("required row missing: '[1.36] works'", rk.inventory_errors(only_setup, req))

    def test_inventory_exactly_once(self) -> None:
        req = StubSuite.required_rows(list(PINNED))
        good = self.rows(req)
        self.assertEqual(rk.inventory_errors(good, req), [])
        cases = {
            "missing row": good[:-1],
            "duplicated row": [*good, good[1]],
            "unexpected row": [*good, rk.CheckResult("[1.37] extra", rk.PASS, "")],
            "N/A not allowlisted": [rk.CheckResult(r.name, rk.NOT_APPLICABLE if r.name == "[1.37] works" else r.status, "") for r in good],
            "PASS on an N/A-only row": good,  # with an N/A-only inventory below
        }
        for name, rows in cases.items():
            with self.subTest(name):
                r = req if name != "PASS on an N/A-only row" else {**req, "[1.37] works": rk.ROW_NA_ONLY}
                self.assertTrue(rk.inventory_errors(rows, r), name)
                self.assertEqual(rk.verdict(rk.MODE_REAL, rows, [], required=r, full_matrix=True), rk.VERDICT_FAIL, name)

    def test_transport_rows_never_na(self) -> None:
        """R2 P1-4: kubectl v1.38's SPDY rows are real requirements (forced
        create-only RBAC fallback), never N/A."""
        rows = rk.transport_rows("1.38", [("a", False), ("b", True)])
        self.assertEqual(rows, {
            "[1.38/websocket] a": rk.ROW_PASS, "[1.38/websocket] b": rk.ROW_REAL_ONLY,
            "[1.38/spdy] spdy-opt-out-removed": rk.ROW_PASS, "[1.38/spdy] a": rk.ROW_PASS, "[1.38/spdy] b": rk.ROW_REAL_ONLY,
        })  # fmt: skip
        rows = rk.transport_rows("1.37", [("a", False)])
        self.assertEqual(rows, {"[1.37/websocket] a": rk.ROW_PASS, "[1.37/spdy] a": rk.ROW_PASS})
        na = [n for s in PINNED for n, v in rk.transport_rows(s, [("a", False), ("b", True)]).items() if rk.NOT_APPLICABLE in v]
        self.assertEqual(na, [])

    def test_missing_or_na_spdy_rows_of_1_38_fail_the_matrix(self) -> None:
        req: rk.RequiredRows = {"setup": rk.ROW_PASS}
        for slot in PINNED:
            req.update(rk.transport_rows(slot, [("a", False), ("b", True)]))
        good = self.rows(req)
        self.assertEqual(rk.verdict(rk.MODE_REAL, good, [], required=req, full_matrix=True), rk.VERDICT_PASS)
        spdy38 = "[1.38/spdy] "
        cases = {
            "all 1.38 SPDY rows N/A": [rk.CheckResult(r.name, rk.NOT_APPLICABLE if r.name.startswith(spdy38) else r.status, "") for r in good],
            "one 1.38 SPDY row N/A": [rk.CheckResult(r.name, rk.NOT_APPLICABLE if r.name == spdy38 + "a" else r.status, "") for r in good],
            "1.38 SPDY rows missing": [r for r in good if not r.name.startswith(spdy38) or r.name.endswith("spdy-opt-out-removed")],
            "one 1.38 SPDY row missing": [r for r in good if r.name != spdy38 + "b"],
            "opt-out row missing": [r for r in good if r.name != spdy38 + "spdy-opt-out-removed"],
            "1.38 SPDY NOT-VERIFIED": [rk.CheckResult(r.name, rk.NOT_VERIFIED if r.name == spdy38 + "a" else r.status, "") for r in good],
        }
        for name, rows in cases.items():
            with self.subTest(name):
                self.assertEqual(rk.verdict(rk.MODE_REAL, rows, [], required=req, full_matrix=True), rk.VERDICT_FAIL, name)

    def test_suite_without_inventory_fails_closed(self) -> None:
        with self.assertRaises(rk.GateError):
            rk.Suite.required_rows(["1.37"])

    def test_gate_check(self) -> None:
        called = []
        with contextlib.redirect_stdout(io.StringIO()):
            g = rk.Gate("g", rk.MODE_FAKE)
            g.check("a", lambda: called.append(1) or "ok", real_only=True)
            g.check("b", lambda: "ok")
            g.check("c", lambda: rk.expect(False, "boom"))
            g.check("d", lambda: {}["missing"])
            g.check("e", lambda: None.attr)  # type: ignore[attr-defined]
            gr = rk.Gate("g", rk.MODE_REAL)
            gr.check("a", lambda: called.append(1) or "ok", real_only=True)
        self.assertEqual(called, [1])
        self.assertEqual([r.status for r in g.results], [rk.NOT_VERIFIED, rk.PASS, rk.FAIL, rk.FAIL, rk.FAIL])
        self.assertIn("boom", g.results[2].detail)
        self.assertIn("AttributeError", g.results[4].detail)
        self.assertEqual(g.counts(), {rk.PASS: 1, rk.FAIL: 3, rk.NOT_VERIFIED: 1, rk.NOT_APPLICABLE: 0})
        with self.assertRaises(rk.Interrupted):  # SIGINT/SIGTERM still abort the run (teardown follows)
            g.check("f", lambda: (_ for _ in ()).throw(rk.Interrupted(2)))
        self.assertEqual(gr.results[0].status, rk.PASS)

    def test_summary_line_parses_with_core_green_regex(self) -> None:
        cg = rk.load_module("rk_core_green_runner", rk.TOOLS / "kubectl-core-green" / "run_core_green.py")
        line = rk.summary_line("test-kubectl-logs", {rk.PASS: 5, rk.FAIL: 1, rk.NOT_VERIFIED: 2}, 12.34, ["1.37=v1.37.3"], rk.MODE_FAKE, rk.VERDICT_FAIL)
        m = cg.SUMMARY_LINE_RE.match(line)
        self.assertIsNotNone(m, line)
        self.assertEqual((m.group("passed"), m.group("failed")), ("5", "1"))
        self.assertIn("counts-for-gate=no", line)
        line = rk.summary_line("test-kubectl-logs", {rk.PASS: 5}, 1.0, ["1.38=v1.38.0"], rk.MODE_REAL, rk.VERDICT_PARTIAL)
        self.assertIsNotNone(cg.SUMMARY_LINE_RE.match(line), line)
        self.assertIn("verdict=PARTIAL-PASS counts-for-gate=no", line)


class LibTransportTests(unittest.TestCase):
    def errs(self, t: str, kind: str, text: str) -> list[str]:
        return rk.transport_errors(t, kind, rk.transport_evidence(text))

    def test_remotecommand(self) -> None:
        self.assertEqual(self.errs("websocket", "remotecommand", tl.KLOG_WS), [])
        self.assertEqual(self.errs("spdy", "remotecommand", tl.KLOG_SPDY), [])
        self.assertTrue(self.errs("websocket", "remotecommand", tl.KLOG_SPDY))
        self.assertTrue(self.errs("spdy", "remotecommand", tl.KLOG_WS))
        self.assertTrue(self.errs("websocket", "remotecommand", tl.KLOG_WS + tl.KLOG_FALLBACK + tl.KLOG_SPDY))
        self.assertTrue(self.errs("websocket", "remotecommand", tl.KLOG_WS + tl.KLOG_FALLBACK))
        self.assertTrue(self.errs("websocket", "remotecommand", ""))
        self.assertTrue(self.errs("spdy", "remotecommand", ""))
        self.assertTrue(self.errs("quic", "remotecommand", tl.KLOG_WS))

    def test_portforward(self) -> None:
        self.assertEqual(self.errs("websocket", "portforward", tl.KLOG_WS_PF), [])
        self.assertEqual(self.errs("spdy", "portforward", tl.KLOG_SPDY_PF), [])
        self.assertTrue(self.errs("websocket", "portforward", tl.KLOG_WS_PF + tl.KLOG_SPDY_PF))
        self.assertTrue(self.errs("spdy", "portforward", tl.KLOG_WS_PF))
        self.assertTrue(self.errs("websocket", "portforward", tl.KLOG_WS))  # exec evidence is not port-forward evidence

    def test_spdy_opt_out_table(self) -> None:
        self.assertEqual(sorted(rk.SPDY_OPT_OUT_REMOVED), ["1.38"])
        self.assertTrue(rk.spdy_leg_available("1.36") and rk.spdy_leg_available("1.37"))
        self.assertFalse(rk.spdy_leg_available("1.38"))
        # What the pinned v1.38.0-beta.0 printed on the SPDY leg (WebSocket first, then fallback).
        seen = rk.transport_evidence(tl.KLOG_WS + tl.KLOG_FALLBACK + tl.KLOG_SPDY)
        self.assertEqual(rk.spdy_opt_out_errors("1.38", "remotecommand", seen), [])
        self.assertTrue(rk.spdy_opt_out_errors("1.38", "remotecommand", rk.transport_evidence(tl.KLOG_SPDY)))
        self.assertEqual(rk.spdy_opt_out_errors("1.38", "portforward", rk.transport_evidence(tl.KLOG_WS_PF + tl.KLOG_SPDY_PF)), [])
        self.assertTrue(rk.spdy_opt_out_errors("1.38", "portforward", rk.transport_evidence(tl.KLOG_SPDY_PF)))

    def test_real_kubectl_v8_formats(self) -> None:
        """Lines exactly as the pinned kubectl v1.36.7 / v1.38.0-beta.0 printed them (-v=8)."""
        ws_then_fallback = (
            'I1205 23:26:52.411554  397086 round_trippers.go:527] "Request" verb="GET" url="https://127.0.0.1:43977/api/v1/namespaces/v8/pods/p/exec?command=echo" headers=<\n'
            "\tSec-Websocket-Protocol: v5.channel.k8s.io\n >\n"
            'I1205 23:26:52.413516  397086 fallback.go:56] "RemoteCommand fallback" err="unable to upgrade streaming request"\n'
            'I1205 23:26:52.413535  397086 round_trippers.go:527] "Request" verb="POST" url="https://127.0.0.1:43977/api/v1/namespaces/v8/pods/p/exec?command=echo" headers=<\n'
            "\tX-Stream-Protocol-Version: v5.channel.k8s.io\n\tX-Stream-Protocol-Version: v4.channel.k8s.io\n >\n"
        )
        ev = rk.transport_evidence(ws_then_fallback)
        self.assertTrue(ev["ws_remotecommand_v5"] and ev["spdy_remotecommand"] and ev["fallback"])
        self.assertEqual(len(rk.transport_errors("websocket", "remotecommand", ev)), 2)
        pf_fallback = (
            "I1205 23:26:52.450229  397101 fallback_dialer.go:84] fallback to secondary dialer from primary dialer err: x\n"
            "\tX-Stream-Protocol-Version: portforward.k8s.io\n"
        )
        ev = rk.transport_evidence(tl.KLOG_WS_PF + pf_fallback)
        self.assertTrue(ev["ws_portforward"] and ev["spdy_portforward"] and ev["fallback"])

    def test_forced_spdy_fallback_evidence(self) -> None:
        """R2 P1-4: the v1.38 SPDY leg counts only if the WebSocket GET was
        offered AND rejected (403), kubectl fell back, and SPDY was requested."""

        def errs(kind: str, text: str) -> list[str]:
            return rk.transport_errors("spdy", kind, rk.transport_evidence(text), via_fallback=True)

        for sub in ("exec", "attach"):
            self.assertEqual(errs("remotecommand", tl.klog_rc_forced_fallback(sub)), [], sub)
        self.assertEqual(errs("portforward", tl.klog_pf_forced_fallback()), [])
        bad = {
            "not rejected": ("remotecommand", tl.klog_rc_forced_fallback(rejected=False)),
            "pf not rejected": ("portforward", tl.klog_pf_forced_fallback(rejected=False)),
            "WebSocket only": ("remotecommand", tl.KLOG_WS),
            "pf WebSocket only": ("portforward", tl.KLOG_WS_PF),
            "SPDY only (opt-out honored)": ("remotecommand", tl.KLOG_SPDY),
            "pf SPDY only": ("portforward", tl.KLOG_SPDY_PF),
            "403 but no fallback": ("remotecommand", tl.KLOG_WS + tl.KLOG_403 + tl.KLOG_SPDY),
            "403 + fallback, no SPDY": ("remotecommand", tl.KLOG_WS + tl.KLOG_403 + tl.KLOG_FALLBACK),
            "no evidence": ("remotecommand", ""),
            "exec evidence for port-forward": ("portforward", tl.klog_rc_forced_fallback()),
        }
        for name, (kind, text) in bad.items():
            with self.subTest(name):
                self.assertTrue(errs(kind, text), name)
        # The plain SPDY-leg rules still refuse a WebSocket attempt (1.36 / 1.37 must honor the opt-out).
        self.assertTrue(rk.transport_errors("spdy", "remotecommand", rk.transport_evidence(tl.klog_rc_forced_fallback())))
        self.assertTrue(rk.connection_errors("x", "spdy", "remotecommand", tl.KLOG_WS + tl.KLOG_FALLBACK + tl.KLOG_SPDY, via_fallback=True))

    # -- R3 P1-2: every streaming request of one kubectl is judged on its own ----

    def test_each_streaming_request_judged_alone(self) -> None:
        """`kubectl cp` opens `test -d` AND `tar` execs: a transcript where
        `test -d` fell back to SPDY but `tar` upgraded over WebSocket FAILS the
        forced-fallback SPDY row (the combined evidence used to pass it)."""
        test_d, tar_ws = tl.klog_rc_forced_fallback(), tl.klog_rc("websocket")
        mixed = test_d + tar_ws
        ev = rk.transport_evidence(mixed)  # the combined evidence alone looks perfect
        self.assertEqual(rk.transport_errors("spdy", "remotecommand", ev, via_fallback=True), [])
        reqs = rk.stream_requests(mixed, "remotecommand")
        self.assertEqual([(r.ws, r.rejected, r.fallback, r.spdy) for r in reqs], [(True, True, True, True), (True, False, False, False)])
        errs = rk.connection_errors("cp into the container", "spdy", "remotecommand", mixed, via_fallback=True)
        self.assertTrue(errs)
        self.assertTrue(all("streaming request 2/2" in e for e in errs), errs)
        # The other order, and the port-forward kind, too.
        self.assertTrue(rk.connection_errors("cp", "spdy", "remotecommand", tar_ws + test_d, via_fallback=True))
        self.assertTrue(rk.connection_errors("pf", "spdy", "portforward", tl.klog_pf_forced_fallback() + tl.klog_pf("websocket"), via_fallback=True))
        # Both requests fell back properly: passes.
        self.assertEqual(rk.connection_errors("cp", "spdy", "remotecommand", test_d + test_d, via_fallback=True), [])
        self.assertEqual(len(rk.stream_requests(test_d + test_d, "remotecommand")), 2)
        # WebSocket leg: every request must stay on WebSocket.
        self.assertEqual(rk.connection_errors("cp", "websocket", "remotecommand", tl.klog_rc("websocket") * 2), [])
        self.assertTrue(rk.connection_errors("cp", "websocket", "remotecommand", tl.klog_rc("websocket") + tl.klog_rc("websocket", fallback=True)))
        # Plain SPDY leg (1.36 / 1.37): one WebSocket request among SPDY ones fails.
        self.assertEqual(rk.connection_errors("cp", "spdy", "remotecommand", tl.klog_rc("spdy") * 2), [])
        self.assertTrue(rk.connection_errors("cp", "spdy", "remotecommand", tl.klog_rc("spdy") + tl.klog_rc("websocket")))
        # No streaming request at all, or only the other kind's: failure.
        self.assertTrue(rk.connection_errors("x", "websocket", "remotecommand", ""))
        self.assertEqual(rk.stream_requests(tl.klog_rc_forced_fallback(), "portforward"), [])

    def test_rejection_belongs_to_the_streaming_request(self) -> None:
        """A 403 answering an unrelated (non-streaming) request between the
        WebSocket offer and the fallback is not that offer's rejection."""
        other_403 = ('I1205 10:00:00.000002   4242 round_trippers.go:527] "Request" verb="GET" url="https://127.0.0.1:6443/api/v1/namespaces/x/pods/p" headers=<\n'
                     " >\n" + tl.KLOG_403)  # fmt: skip
        text = tl.KLOG_WS + other_403 + tl.KLOG_FALLBACK + tl.KLOG_SPDY + tl.KLOG_101
        errs = rk.connection_errors("exec", "spdy", "remotecommand", text, via_fallback=True)
        self.assertTrue(any("not rejected" in e for e in errs), errs)
        # The real v1.38 formats (the 403 in the fallback error) still count.
        real = (
            'I1205 23:26:52.411554  397086 round_trippers.go:527] "Request" verb="GET" url="https://127.0.0.1:43977/api/v1/namespaces/v8/pods/p/exec?command=echo" headers=<\n'
            "\tSec-Websocket-Protocol: v5.channel.k8s.io\n >\n"
            'I1205 23:26:52.413516  397086 fallback.go:56] "RemoteCommand fallback" err="unable to upgrade streaming request: pods \\"p\\" is forbidden"\n'
            'I1205 23:26:52.413535  397086 round_trippers.go:527] "Request" verb="POST" url="https://127.0.0.1:43977/api/v1/namespaces/v8/pods/p/exec?command=echo" headers=<\n'
            "\tX-Stream-Protocol-Version: v5.channel.k8s.io\n\tX-Stream-Protocol-Version: v4.channel.k8s.io\n >\n"
            'I1205 23:26:52.421535  397086 round_trippers.go:632] "Response" status="101 Switching Protocols" headers=<\n'
            "\tConnection: Upgrade\n\tUpgrade: SPDY/3.1\n\tX-Stream-Protocol-Version: v4.channel.k8s.io\n > milliseconds=8\n"
        )
        self.assertEqual(rk.connection_errors("exec", "spdy", "remotecommand", real, via_fallback=True), [])
        self.assertEqual(len(rk.stream_requests(real, "remotecommand")), 1)

    # -- R4 P1-1 / P1-2: response headers stay with their request; every streaming URL is judged

    @staticmethod
    def repo_fixtures() -> dict[str, str]:
        """The kubectl `-v=8` transcripts of tools/kubectl-skew-harness/tests/test_fixes.py, verbatim."""
        import ast

        tree = ast.parse((REPO / "tools" / "kubectl-skew-harness" / "tests" / "test_fixes.py").read_text(encoding="utf-8"))
        out = {}
        for node in tree.body:
            if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
                if node.targets[0].id in ("WS_LOG", "SPDY_REQ", "FAILED_WS"):
                    out[node.targets[0].id] = ast.literal_eval(node.value)
        return out

    def test_response_headers_never_open_a_request(self) -> None:
        """R4 P1-1: the repository fixture's `101` responses echo
        `Sec-Websocket-Protocol` / `X-Stream-Protocol-Version`; those response
        headers belong to the request they answer. A 403 -> fallback -> SPDY
        101 exchange is ONE forced-fallback request, and it passes."""
        fx = self.repo_fixtures()
        self.assertEqual(sorted(fx), ["FAILED_WS", "SPDY_REQ", "WS_LOG"])
        fallback = 'I1203 20:56:14.553000    3244 fallback.go:56] "RemoteCommand fallback" err="unable to upgrade streaming request: 403 Forbidden"\n'
        forced = fx["FAILED_WS"].replace("400 Bad Request", "403 Forbidden") + fallback + fx["SPDY_REQ"]
        reqs = rk.stream_requests(forced, "remotecommand")
        self.assertEqual(len(reqs), 1, reqs)
        r = reqs[0]
        self.assertEqual((r.ws, r.rejected, r.fallback, r.spdy, r.upgraded), (True, True, True, True, True))
        self.assertEqual([(a.verb, a.status) for a in r.attempts], [("GET", 403), ("POST", 101)])
        self.assertEqual(r.attempts[1].negotiated, [("x-stream-protocol-version", "v4.channel.k8s.io")])
        self.assertEqual(rk.connection_errors("exec", "spdy", "remotecommand", forced, via_fallback=True), [])
        # The plain legs of the same fixture: one request each, response headers attached.
        self.assertEqual(len(rk.stream_requests(fx["WS_LOG"], "remotecommand")), 1)
        self.assertEqual(rk.connection_errors("exec", "websocket", "remotecommand", fx["WS_LOG"]), [])
        self.assertEqual(len(rk.stream_requests(fx["SPDY_REQ"], "remotecommand")), 1)
        self.assertEqual(rk.connection_errors("exec", "spdy", "remotecommand", fx["SPDY_REQ"]), [])
        # The fixture's silent fallback (400, no 403) still fails the forced leg and the WebSocket leg.
        silent = fx["FAILED_WS"] + fallback.replace(": 403 Forbidden", "") + fx["SPDY_REQ"]
        self.assertTrue(rk.connection_errors("exec", "spdy", "remotecommand", silent, via_fallback=True))
        self.assertTrue(rk.connection_errors("exec", "websocket", "remotecommand", fx["FAILED_WS"] + fx["SPDY_REQ"]))

    def test_every_streaming_url_needs_its_own_101(self) -> None:
        """R4 P1-2: a WebSocket exec answered `400 Bad Request` followed by a
        good one, or a second exec offering only an unrecognized protocol, FAILS:
        every streaming URL is a record with its own status and negotiation."""
        fx = self.repo_fixtures()
        bad_then_good = fx["FAILED_WS"] + fx["WS_LOG"]
        reqs = rk.stream_requests(bad_then_good, "remotecommand")
        self.assertEqual([(r.attempts[0].status, r.upgraded) for r in reqs], [(400, False), (101, True)])
        errs = rk.connection_errors("cp into the container", "websocket", "remotecommand", bad_then_good)
        self.assertTrue(any("streaming request 1/2" in e and "answered 400" in e for e in errs), errs)
        unrecognized = fx["WS_LOG"].replace("/pods/p1/exec?command=echo&stdout=true", "/pods/p1/exec?command=tar")
        unrecognized = fx["WS_LOG"] + unrecognized.split("\n", 6)[-1].replace("v5.channel.k8s.io", "v9.example.io")
        reqs = rk.stream_requests(unrecognized, "remotecommand")
        self.assertEqual(len(reqs), 2, reqs)
        self.assertEqual(reqs[1].attempts[0].offer, "")
        errs = rk.connection_errors("cp", "websocket", "remotecommand", unrecognized)
        self.assertTrue(any("streaming request 2/2" in e and "no recognized remotecommand stream protocol" in e for e in errs), errs)
        # No offer header at all, a missing 101, a 101 negotiating a protocol never offered: all fail.
        no_hdr = 'I1 0 1 round_trippers.go:527] "Request" verb="GET" url="https://h/api/v1/namespaces/n/pods/p/attach?stdout=true" headers=<\n >\n' + tl.KLOG_101_WS
        self.assertTrue(rk.connection_errors("attach", "websocket", "remotecommand", no_hdr))
        self.assertTrue(rk.connection_errors("exec", "websocket", "remotecommand", tl.klog_rc("websocket", status101=False)))
        wrong = tl.KLOG_WS + tl.klog_101("Sec-Websocket-Protocol", "v4.channel.k8s.io")
        self.assertTrue(any("negotiated 'v4.channel.k8s.io'" in e for e in rk.connection_errors("exec", "websocket", "remotecommand", wrong)))
        cross = tl.KLOG_WS + tl.KLOG_101_SPDY
        self.assertTrue(rk.connection_errors("exec", "websocket", "remotecommand", cross))
        for kind, good in (("remotecommand", tl.klog_rc("websocket")), ("portforward", tl.klog_pf("websocket"))):
            self.assertEqual(rk.connection_errors("x", "websocket", kind, good), [], kind)
        self.assertEqual(rk.connection_errors("pf", "spdy", "portforward", tl.klog_pf("spdy")), [])
        self.assertEqual(rk.connection_errors("pf", "spdy", "portforward", tl.klog_pf_forced_fallback(), via_fallback=True), [])

    # -- R3 P1-1: `auth can-i` asks about the subresource, never a pod named `exec`

    def test_can_i_uses_subresource_flag(self) -> None:
        self.assertEqual(rk.can_i_args("create", "pods/exec", "ns", "u"),
                         ["auth", "can-i", "create", "pods", "--subresource=exec", "-n", "ns", "--as=u"])  # fmt: skip
        for bad in ("pods", "pods/", "/exec", "pods/exec/x"):
            with self.subTest(bad=bad), self.assertRaises(rk.GateError):
                rk.can_i_args("get", bad, "ns", "u")
        calls: list[tuple[str, ...]] = []

        class K:
            def apply(self, obj: dict) -> None:
                return None

            def run(self, *args: str, **kw: object) -> rk.KResult:
                calls.append(args)
                yes = args[2] == "create"
                return rk.KResult(list(args), 0 if yes else 1, b"yes\n" if yes else b"no\n", "")

        subs = ("pods/exec", "pods/attach", "pods/portforward")
        rk.ensure_spdy_fallback_rbac(K(), "ns", subs, [], timeout=5)  # type: ignore[arg-type]

        class Cut(K):
            """R4 P1-9: `get` answered `no` with rc 125 and stderr cut off: never a denial."""

            def run(self, *args: str, **kw: object) -> rk.KResult:
                if args[2] == "create":
                    return rk.KResult(list(args), 0, b"yes\n", "")
                return rk.KResult(list(args), rk.RC_CAPTURE_INCOMPLETE, b"no\n", "", stderr_complete=False, exit_rc=1)

        once = mock.patch.object(rk, "wait_until", lambda desc, fn, timeout, **kw: rk.expect(fn(), f"timed out: {desc}"))
        with once, self.assertRaisesRegex(rk.GateError, "create-only RBAC"):
            rk.ensure_spdy_fallback_rbac(Cut(), "ns", subs, [], timeout=5)  # type: ignore[arg-type]
        self.assertEqual(len(calls), 2 * len(subs))
        for args in calls:
            self.assertEqual(args[:2], ("auth", "can-i"))
            self.assertEqual(args[3], "pods", args)
            self.assertFalse(any(a.startswith("pods/") for a in args), f"positional pods/<sub> names a pod: {args}")
        self.assertEqual(sorted({a for c in calls for a in c if a.startswith("--subresource=")}),
                         ["--subresource=attach", "--subresource=exec", "--subresource=portforward"])  # fmt: skip

    def test_spdy_fallback_flags_only_on_streaming_verbs(self) -> None:
        k38 = rk.Kubectl(pathlib.Path("/k"), "1.38", "v1.38.0", pathlib.Path("/kc"), pathlib.Path("/h"))
        k37 = rk.Kubectl(pathlib.Path("/k"), "1.37", "v1.37.3", pathlib.Path("/kc"), pathlib.Path("/h"))
        as_ = f"--as={rk.SPDY_FALLBACK_USER}"
        for verb in sorted(rk.STREAM_VERBS):
            self.assertEqual(k38.argv([verb, "x"], "spdy"), ["/k", as_, verb, "x"], verb)
            self.assertEqual(k38.argv([verb, "x"], "websocket"), ["/k", verb, "x"], verb)
            self.assertEqual(k38.argv([verb, "x"]), ["/k", verb, "x"], verb)
            self.assertEqual(k37.argv([verb, "x"], "spdy"), ["/k", verb, "x"], verb)
        for verb in ("get", "proxy", "logs", "apply", "auth", "wait"):
            self.assertEqual(k38.global_flags([verb, "x"], "spdy"), [], verb)
        self.assertEqual(k38.global_flags([], "spdy"), [])
        self.assertTrue(rk.spdy_via_fallback("1.38", "spdy"))
        for slot, t in (("1.38", "websocket"), ("1.38", None), ("1.37", "spdy"), ("1.36", "spdy")):
            self.assertFalse(rk.spdy_via_fallback(slot, t), (slot, t))

    def test_spdy_fallback_rbac_is_create_only(self) -> None:
        read = [{"apiGroups": [""], "resources": ["pods"], "verbs": ["get", "list", "watch"]}]
        role, binding = rk.spdy_fallback_rbac("ns", ["pods/exec", "pods/attach"], read)
        self.assertEqual((role["kind"], binding["kind"]), ("Role", "RoleBinding"))
        streaming = [r for r in role["rules"] if any(res.startswith("pods/") for res in r["resources"])]
        self.assertEqual(streaming, [{"apiGroups": [""], "resources": ["pods/exec", "pods/attach"], "verbs": ["create"]}])
        self.assertEqual(binding["subjects"], [{"kind": "User", "apiGroup": "rbac.authorization.k8s.io", "name": rk.SPDY_FALLBACK_USER}])
        self.assertEqual(binding["roleRef"]["name"], role["metadata"]["name"])

    def test_env(self) -> None:
        k = rk.Kubectl(pathlib.Path("/k"), "1.37", "v1.37.3", pathlib.Path("/kc"), pathlib.Path("/h"))
        self.assertEqual(k.env("spdy")["KUBECTL_REMOTE_COMMAND_WEBSOCKETS"], "false")
        self.assertEqual(k.env("spdy")["KUBECTL_PORT_FORWARD_WEBSOCKETS"], "false")
        self.assertEqual(k.env("websocket")["KUBECTL_REMOTE_COMMAND_WEBSOCKETS"], "true")
        self.assertNotIn("KUBECTL_REMOTE_COMMAND_WEBSOCKETS", k.env())
        self.assertEqual(k.env()["KUBECONFIG"], "/kc")
        with self.assertRaises(rk.GateError):
            k.env("quic")

    def test_strip_klog(self) -> None:
        text = tl.KLOG_WS + "err\n" + tl.KLOG_SPDY + "command terminated with exit code 7\n"
        self.assertEqual(rk.strip_klog(text), "err\ncommand terminated with exit code 7\n")
        self.assertEqual(rk.strip_klog("plain\n  indented\n"), "plain\n  indented\n")


class LibTeardownTests(unittest.TestCase):
    MOUNTINFO = (
        b"22 1 0:21 / / rw - ext4 /dev/sda1 rw\n"
        b"30 22 0:30 / /tmp/rk/run-1/data/pods/x rw - tmpfs tmpfs rw\n"
        b"31 30 0:31 / /tmp/rk/run-1/data/pods/x/vol\\040a rw - tmpfs tmpfs rw\n"
        b"32 22 0:32 / /tmp/rk/run-10 rw - tmpfs tmpfs rw\n"
        b"33 22 0:33 / /run/rkkr-a/netns rw shared:5 - nsfs nsfs rw\n"
    )

    def test_mounts_beneath(self) -> None:
        self.assertEqual(
            rk.mounts_beneath(["/tmp/rk/run-1", "/run/rkkr-a"], self.MOUNTINFO),
            ["/tmp/rk/run-1/data/pods/x/vol a", "/tmp/rk/run-1/data/pods/x", "/run/rkkr-a/netns"],
        )
        self.assertEqual(rk.mounts_beneath(["/tmp/rk/run-2"], self.MOUNTINFO), [])

    # -- P1-9: raw bytes, split only on b"\n" / b" " ---------------------------

    def test_mountinfo_unicode_separators_are_not_separators(self) -> None:
        # U+2028 (LINE SEPARATOR) and U+00A0 (NBSP) are NOT escaped by the
        # kernel; str.splitlines()/str.split() would break the record on them.
        root = "/tmp/rk/run nb"
        nasty = (
            b"40 22 0:40 / /tmp/rk/run\xc2\xa0nb/data/pods/y\xe2\x80\xa8z rw - tmpfs tmpfs rw\n"
            b"41 22 0:41 / /tmp/rk/run\xc2\xa0nb/a\\134b\\011c rw - tmpfs tmpfs rw\n"
            b"42 22 0:42 / /tmp/rk/run\xc2\xa0nb/cr\rx rw - tmpfs tmpfs rw\n"
        )
        got = rk.mounts_beneath([root], self.MOUNTINFO + nasty)
        self.assertEqual(sorted(got), sorted([
            "/tmp/rk/run nb/data/pods/y z", "/tmp/rk/run nb/a\\b\tc", "/tmp/rk/run nb/cr\rx",
        ]))  # fmt: skip
        self.assertEqual([os.fsencode(g) for g in got if "pods" in g], [b"/tmp/rk/run\xc2\xa0nb/data/pods/y\xe2\x80\xa8z"])
        # Non-UTF-8 bytes survive the round trip (umount gets the exact bytes).
        raw = b"50 22 0:50 / /tmp/rk/run-1/\xff\xfe rw - tmpfs tmpfs rw\n"
        self.assertEqual([os.fsencode(m) for m in rk.mounts_beneath(["/tmp/rk/run-1"], raw)], [b"/tmp/rk/run-1/\xff\xfe"])

    def test_mountinfo_fails_closed(self) -> None:
        bad = {
            "str, not bytes": self.MOUNTINFO.decode(),
            "truncated": self.MOUNTINFO[:-1],
            "double space": b"22 1 0:21 /  / rw - ext4 /dev/sda1 rw\n",
            "no separator": b"22 1 0:21 / / rw ext4 /dev/sda1 rw\n",
            "tab-separated": b"22\t1\t0:21\t/\t/\trw\t-\text4\t/dev/sda1\trw\n",
            "empty record": b"22 1 0:21 / / rw - ext4 /dev/sda1 rw\n\n",
        }
        for name, raw in bad.items():
            with self.subTest(name), self.assertRaises(rk.GateError):
                rk.mounts_beneath(["/tmp"], raw)  # type: ignore[arg-type]

    def test_proc_mounts_also_checked(self) -> None:
        mounts = b"tmpfs /tmp/rk/run-1/hidden\\040x tmpfs rw 0 0\n/dev/sda1 / ext4 rw 0 0\n"
        self.assertEqual(rk.mounts_beneath(["/tmp/rk/run-1"], b"", mounts), ["/tmp/rk/run-1/hidden x"])
        with self.assertRaises(rk.GateError):
            rk.mounts_beneath(["/tmp"], b"", b"tmpfs /tmp tmpfs rw 0\n")
        with self.assertRaises(rk.GateError):
            rk.parse_proc_mounts(b"tmpfs /tmp/a\xc2\xa0b tmpfs rw 0 0 extra\n")

    def test_mountinfo_bytes_from_this_host_parse(self) -> None:
        info, mounts = rk.read_mount_tables()
        self.assertTrue(rk.parse_mountinfo(info))
        self.assertTrue(rk.parse_proc_mounts(mounts))

    # -- P1-10: only verified-owned processes are signalled -------------------

    def test_classify_processes(self) -> None:
        me = os.getpid()
        procs = [
            rk.ProcInfo(10, "/opt/rk/rustkube-rt --socket /run/rkkr-a/rt.sock", "/system.slice", ppid=me, pgid=10, sid=10),
            rk.ProcInfo(11, "sleep 3600", "/rkkr-b/rk-managed-1/pod-u/ctr-1", ppid=1, pgid=11, sid=11),
            rk.ProcInfo(12, "sleep 3600", "/rkkr-bb/x", ppid=1, pgid=12, sid=12),
            rk.ProcInfo(13, "tail -f /run/rkkr-a/server.log", "/user.slice/user-1000.slice/session-2.scope", ppid=900, pgid=13, sid=900),
            rk.ProcInfo(14, "grandchild", "/system.slice", ppid=10, pgid=10, sid=10),
            rk.ProcInfo(15, "in-server-session", "/user.slice", ppid=1, pgid=777, sid=777),
            rk.ProcInfo(16, "zombie /run/rkkr-a", "/rkkr-b/x", ppid=me, state="Z"),
            rk.ProcInfo(me, "python /run/rkkr-a", "/"),
        ]
        scope = rk.RunScope(me, rk.CGROUP_ROOT / "rkkr-b", frozenset({777}), ("/run/rkkr-a",))
        owned, diag = rk.classify_processes(procs, scope)
        self.assertEqual([p.pid for p in owned], [10, 11, 14, 15])
        self.assertEqual([p.pid for p in diag], [13])  # the observer is diagnostic only
        owned, diag = rk.classify_processes(procs, rk.RunScope(me, None, frozenset(), ("/run/rkkr-a",)), exclude=[10])
        self.assertEqual([p.pid for p in owned], [14])
        self.assertEqual([p.pid for p in diag], [13])

    def test_parse_proc_stat(self) -> None:
        line = "4242 (a) b (c) R 1 4242 4243 0 -1 4194560 1 0 0 0 0 0 0 0 20 0 1 0 987654 1 2 3\n"
        self.assertEqual(rk.parse_proc_stat(line), ("R", 1, 4242, 4243, 987654))
        me = rk.read_proc(os.getpid())
        self.assertIsNotNone(me)
        self.assertEqual((me.pid, me.pgid, me.sid), (os.getpid(), os.getpgid(0), os.getsid(0)))

    def test_observer_with_run_path_in_argv_is_never_signalled(self) -> None:
        # An unrelated `tail -f <run-dir>/server.log`-style observer, NOT our
        # descendant (double-forked away, re-parented to init, own session).
        with tempfile.TemporaryDirectory() as d:
            run_dir = pathlib.Path(d) / "run"
            run_dir.mkdir()
            pidfile = pathlib.Path(d) / "pid"
            code = (
                "import os, sys, time\n"
                "if os.fork(): os._exit(0)\n"
                "os.setsid()\n"
                f"open({str(pidfile)!r}, 'w').write(str(os.getpid()))\n"
                "time.sleep(60)\n"
            )
            subprocess.run([sys.executable, "-c", code, f"{run_dir}/server.log"], check=True)
            deadline = time.monotonic() + 5
            while not pidfile.exists() or not pidfile.read_text():
                self.assertLess(time.monotonic(), deadline)
                time.sleep(0.02)
            pid = int(pidfile.read_text())
            try:
                diags: list[str] = []
                problem = rk.leak_step(rk.RunScope(os.getpid(), None, frozenset(), (str(run_dir),)), diags)
                self.assertIsNone(problem)
                self.assertTrue(any(str(pid) in d for d in diags), diags)
                time.sleep(0.1)
                self.assertIsNotNone(rk.read_proc(pid), "observer was signalled")
            finally:
                with contextlib.suppress(ProcessLookupError):
                    os.kill(pid, signal.SIGKILL)

    def test_kill_verified_checks_starttime(self) -> None:
        p = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
        self.addCleanup(lambda: (p.kill(), p.wait()))
        info = rk.read_proc(p.pid)
        self.assertIsNotNone(info)
        stale = dataclasses.replace(info, starttime=info.starttime - 1)  # a recycled PID's old identity
        self.assertFalse(rk.kill_verified(stale))
        self.assertIsNone(p.poll())
        self.assertTrue(rk.kill_verified(info))
        self.assertEqual(p.wait(timeout=10), -signal.SIGKILL)

    # -- P1-14: ip -j route, fail closed, typed routes ---------------------------

    ROUTES = [
        {"dst": "default", "gateway": "192.168.1.1", "dev": "eth0", "flags": []},
        {"dst": "10.244.0.7", "dev": "veth1", "scope": "host", "flags": []},
        {"dst": "10.245.0.1", "dev": "x", "flags": []},
        {"dst": "10.244.1.0/24", "dev": "y", "flags": []},
        {"type": "local", "dst": "10.244.0.1", "dev": "veth0", "table": "local", "protocol": "kernel", "scope": "host", "prefsrc": "10.244.0.1", "flags": []},
        {"type": "broadcast", "dst": "10.244.0.255", "dev": "cni0", "table": "local", "prefsrc": "10.244.0.1", "flags": []},
        {"dst": "10.0.0.0/8", "dev": "cni0", "prefsrc": "10.244.0.1", "flags": []},
    ]

    def test_routes(self) -> None:
        got = rk.routes_in_subnet(0, json.dumps(self.ROUTES), rk.CNI_SUBNET)
        self.assertEqual(len(got), 4, got)
        self.assertTrue(any("type=local dst=10.244.0.1 dev=veth0 table=local" in r for r in got), got)
        self.assertTrue(any(r.startswith("dst=10.244.0.7") for r in got), got)
        self.assertFalse(any("10.244.1.0/24" in r or "10.245.0.1" in r for r in got), got)
        self.assertEqual(rk.routes_in_subnet(0, json.dumps(self.ROUTES[:1] + self.ROUTES[2:4]), rk.CNI_SUBNET), [])
        self.assertEqual(rk.routes_in_subnet(0, "[]", rk.CNI_SUBNET), [])

    def test_routes_fail_closed(self) -> None:
        for rc, out in ((2, json.dumps(self.ROUTES)), (1, ""), (0, ""), (0, "not json"), (0, "{}"), (0, '[{"dev": "x"}]'), (0, '[{"dst": "bogus"}]'), (0, '["x"]')):
            with self.subTest(rc=rc, out=out[:20]), self.assertRaises(rk.GateError):
                rk.routes_in_subnet(rc, out, rk.CNI_SUBNET, "Error: ...")

    def test_ip_route_json_on_this_host(self) -> None:
        if shutil.which("ip") is None:
            self.fail("iproute2 `ip` is required by --node-local and by this test")
        rc, out, err = rk.ip_route_json()
        self.assertEqual(rc, 0, err)
        rk.routes_in_subnet(rc, out, "192.0.2.0/24", err)  # parses this host's real table

    def test_run_teardown_runs_every_step(self) -> None:
        ran = []

        def boom() -> str:
            ran.append("boom")
            raise OSError("disk")

        fails = rk.run_teardown([("a", lambda: ran.append("a")), ("b", boom), ("c", lambda: ran.append("c") or "leak")])
        self.assertEqual(ran, ["a", "boom", "c"])
        self.assertEqual(fails, ["b: OSError: disk", "c: leak"])

    def test_server_stop_errors(self) -> None:
        self.assertEqual(rk.server_stop_errors({"how": "sigterm", "rc": 0}), [])
        self.assertEqual(rk.server_stop_errors({"how": "sigterm", "rc": 0, "survivors": []}), [])
        for bad in ({"how": "sigterm", "rc": 1}, {"how": "sigkill", "rc": -9}, {"how": "exited-early", "rc": 0}, {"how": "not-started", "rc": None},
                    {"how": "sigterm", "rc": 0, "survivors": [(4242, "sleep")]}):  # fmt: skip
            self.assertTrue(rk.server_stop_errors(bad), bad)

    # -- P1-13: leftovers are recorded BEFORE the corrective cleanup ----------

    def test_cgroup_tree_leftovers_are_failures(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            root = pathlib.Path(d) / "cg"
            root.mkdir()
            self.assertIsNone(rk.remove_cgroup_tree(root))  # the server removed everything it made
            self.assertFalse(root.exists())
            (root / "a" / "b").mkdir(parents=True)  # empty child cgroups the server left behind
            problem = rk.remove_cgroup_tree(root)
            self.assertIn("2 child cgroup(s) left", problem or "")
            self.assertFalse(root.exists(), "corrective cleanup still ran")
            (root / "x").mkdir(parents=True)
            (root / "cgroup.events").write_text("populated 1\nfrozen 0\n")
            problem = rk.remove_cgroup_tree(root, kill_wait_s=0.2) or ""
            self.assertIn("still has processes", problem)
            self.assertIn("child cgroup(s) left", problem)


class LibServerLifecycleTests(TmpCase):
    def kubectl(self) -> rk.Kubectl:
        kbin = tl.write_script(self.tmp / "kubectl", tl.FAKE_READY_KUBECTL)
        home = self.tmp / "home"
        home.mkdir()
        return rk.Kubectl(kbin, "1.37", "v1.37.3", self.tmp / "run" / "data" / "admin.kubeconfig", home)

    def server(self, behavior: str) -> rk.ReleaseServer:
        bins = tl.fake_bin_dir(self.tmp / "bin")
        data = self.tmp / "run" / "data"
        (self.tmp / "run").mkdir()
        argv = rk.server_argv(bins, data, api_port=rk.pick_free_port(), metrics_port=rk.pick_free_port(), mode=rk.MODE_FAKE)
        s = rk.ReleaseServer(argv, data, self.tmp / "run" / "server.log")
        env = dict(os.environ, FAKE_SERVER_BEHAVIOR=behavior)
        with mock.patch.dict(os.environ, env):
            s.start()
        self.addCleanup(lambda: s.proc and rk.stop_group(s.proc, signal.SIGKILL, 1.0))
        return s

    def test_clean_lifecycle_and_argv(self) -> None:
        s = self.server("clean")
        s.wait_ready(self.kubectl(), timeout=20)
        recorded = json.loads((s.data_dir / "argv.json").read_text())
        self.assertEqual(recorded, s.argv[1:])
        self.assertEqual(rk.server_stop_errors(s.stop()), [])

    def test_ignores_sigterm(self) -> None:
        s = self.server("ignore-term")
        s.wait_ready(self.kubectl(), timeout=20)
        with mock.patch.object(rk, "SERVER_TERM_TIMEOUT_S", 1.0):
            info = s.stop()
        self.assertEqual(info["how"], "sigkill")
        self.assertTrue(rk.server_stop_errors(info))

    def test_unclean_exit_code(self) -> None:
        s = self.server("exit1")
        s.wait_ready(self.kubectl(), timeout=20)
        info = s.stop()
        self.assertEqual(info, {"how": "sigterm", "rc": 1, "survivors": []})
        self.assertTrue(rk.server_stop_errors(info))

    def test_crash_before_ready(self) -> None:
        s = self.server("crash")
        with self.assertRaisesRegex(rk.GateError, "exited early"):
            s.wait_ready(self.kubectl(), timeout=20)
        self.assertEqual(s.stop()["how"], "exited-early")

    def test_escaped_process_is_owned_via_subreaper(self) -> None:
        rk.set_child_subreaper(True)
        self.addCleanup(rk.set_child_subreaper, False)
        s = self.server("leak")
        s.wait_ready(self.kubectl(), timeout=20)
        self.assertEqual(rk.server_stop_errors(s.stop()), [])
        scope = rk.RunScope(os.getpid(), None, frozenset(), (str(s.data_dir),))
        deadline = time.monotonic() + 5
        owned: list[rk.ProcInfo] = []
        while not owned and time.monotonic() < deadline:
            owned, _ = rk.classify_processes(rk.read_procs(), scope)
            time.sleep(0.05)
        self.assertTrue(owned, "the setsid()ed child re-parented to the harness and is ours")
        diags: list[str] = []
        self.assertIsNotNone(rk.leak_step(scope, diags))
        self.assertIsNone(rk.leak_step(scope, diags))  # killed (verified) and reaped by the step

    def test_group_survivors_recorded_before_kill(self) -> None:
        """P1-13: the server exits 0 on SIGTERM, but a member of its process
        group survives: recorded (failure) BEFORE the corrective SIGKILL."""
        s = self.server("leak-group")
        s.wait_ready(self.kubectl(), timeout=20)
        deadline = time.monotonic() + 10
        while not rk.group_members(rk.read_procs(), s.proc.pid) and time.monotonic() < deadline:
            time.sleep(0.05)
        info = s.stop()
        self.assertEqual((info["how"], info["rc"]), ("sigterm", 0))
        self.assertTrue(info["survivors"], info)
        self.assertIn("group-member", info["survivors"][0][1])
        errs = rk.server_stop_errors(info)
        self.assertTrue(any("outlived" in e for e in errs), errs)
        pid, deadline = info["survivors"][0][0], time.monotonic() + 5
        left = rk.read_proc(pid)
        while left is not None and left.state not in ("Z", "X") and time.monotonic() < deadline:
            time.sleep(0.05)
            left = rk.read_proc(pid)
        self.assertTrue(left is None or left.state in ("Z", "X"), "corrective SIGKILL ran after recording")
        self.assertIs(s.stop(), info)  # idempotent

    def test_sigterm_during_spawn_still_registers_server(self) -> None:
        """P1-12: a SIGTERM delivered while Popen runs is held until
        `self.proc` is assigned; `stop()` then stops the real server."""
        bins = tl.fake_bin_dir(self.tmp / "bin")
        data = self.tmp / "run" / "data"
        (self.tmp / "run").mkdir()
        argv = rk.server_argv(bins, data, api_port=rk.pick_free_port(), metrics_port=rk.pick_free_port(), mode=rk.MODE_FAKE)
        s = rk.ReleaseServer(argv, data, self.tmp / "run" / "server.log")
        real_popen = subprocess.Popen

        def popen_with_sigterm(*a: object, **kw: object) -> subprocess.Popen:  # type: ignore[type-arg]
            proc = real_popen(*a, **kw)  # type: ignore[call-overload]
            os.kill(os.getpid(), signal.SIGTERM)  # arrives before spawn() returns
            time.sleep(0.05)  # the Python-level handler runs here (held: depth > 0)
            return proc

        with rk.SignalGuard() as guard:
            rk._GUARD = guard
            try:
                with mock.patch.object(rk.subprocess, "Popen", popen_with_sigterm), self.assertRaises(rk.Interrupted):
                    s.start()
            finally:
                rk._GUARD = None
        self.addCleanup(lambda: s.proc and rk.stop_group(s.proc, signal.SIGKILL, 1.0))
        self.assertIsNotNone(s.proc, "the spawned server was registered before the deferred SIGTERM")
        info = s.stop(term_timeout=10)
        self.assertNotEqual(info["how"], "not-started")
        self.assertIsNotNone(s.proc.returncode)


class StubSuite(rk.Suite):
    gate = "stub"
    fail_check = False
    skip_slot = ""
    close_signal = 0
    close_rename_to: pathlib.Path | None = None

    def close(self) -> None:
        if self.close_signal:  # a SIGINT/SIGTERM that lands during teardown
            os.kill(os.getpid(), self.close_signal)
        if self.close_rename_to is not None:  # the run directory is renamed away mid-teardown
            os.rename(self.ctx.run_dir, self.close_rename_to)

    @classmethod
    def required_rows(cls, slots):  # noqa: ANN001, ANN206
        rows: rk.RequiredRows = {"setup": rk.ROW_PASS}
        for s in slots:
            rows[f"[{s}] works"] = rk.ROW_PASS
            rows[f"[{s}] real"] = rk.ROW_REAL_ONLY
        return rows

    def setup(self, k: rk.Kubectl) -> None:
        return None

    def run_slot(self, k: rk.Kubectl, g: rk.Gate) -> None:
        if k.slot == self.skip_slot:
            return  # a suite that silently drops a slot's rows
        g.check(f"[{k.slot}] works", lambda: "ok")
        g.check(f"[{k.slot}] real", lambda: "ok", real_only=True)
        if self.fail_check:
            g.check(f"[{k.slot}] broken", lambda: rk.expect(False, "wrong exit code 0, want 7"))


class StubNode:
    """Stands in for `rk.RealNode` (no root needed): --node-local verdict logic."""

    instances: list["StubNode"] = []

    def __init__(self, gate, args, run_dir, image_files, run_pin=None) -> None:  # noqa: ANN001
        self.run_pin, self.image, self.cg_parent = run_pin, "img", None
        self.run_dir_existed_at_unlock: bool | None = None
        StubNode.instances.append(self)

    def setup(self) -> rk.RealNodeArgs:
        x = pathlib.Path("/nonexistent")
        return rk.RealNodeArgs(x / "rt.sock", x, rk.CGROUP_ROOT / "rkkr-stub", x, x, "127.0.0.1:1", "192.0.2.10")

    def teardown_steps(self, diagnostics: list[str]):  # noqa: ANN201
        scope = rk.RunScope(os.getpid(), None, frozenset(), (str(self.run_pin.path),))
        return [("leaked processes", lambda: rk.leak_step(scope, diagnostics)), ("mounts", lambda: rk.unmount_beneath([self.run_pin]))]

    def unlock_step(self) -> None:
        self.run_dir_existed_at_unlock = os.path.lexists(self.run_pin.path)


class LibRunGateTests(TmpCase):
    def run_gate(self, behavior: str, fail_check: bool = False, kubectl: str = "1.37", node_local: bool = False,
                 skip_slot: str = "", extra: tuple = (), close_signal: int = 0, close_rename_to: pathlib.Path | None = None,
                 via_main: bool = False, report_dir: pathlib.Path | None = None) -> tuple[int, dict]:  # fmt: skip
        mode = rk.MODE_REAL if node_local else rk.MODE_FAKE
        bins = tl.fake_bin_dir(self.tmp / "bin", mode)
        kbin = tl.write_script(self.tmp / "kubectl", tl.FAKE_READY_KUBECTL)
        report = (report_dir or self.tmp) / f"report-{behavior}.json"
        argv = ["--bin-dir", str(bins), "--work-dir", str(self.tmp / "work"), "--report", str(report)]
        argv += ["--kubectl", kubectl] if kubectl else []
        argv += ["--node-local"] if node_local else []
        args = parse(argv)

        def kubectls(slots, cache, kubeconfig, home_root):  # noqa: ANN001
            home_root.mkdir(parents=True, exist_ok=True)
            return [rk.Kubectl(kbin, s, f"v{s}.0", kubeconfig, home_root) for s in slots]

        suite = type("S", (StubSuite,), {"fail_check": fail_check, "skip_slot": skip_slot, "close_signal": close_signal,
                                         "close_rename_to": close_rename_to})  # fmt: skip
        StubNode.instances.clear()
        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.object(rk, "pinned_kubectls", kubectls))
            stack.enter_context(mock.patch.object(rk, "endpoint_from_kubeconfig", lambda k, d: None))
            stack.enter_context(mock.patch.object(rk, "SERVER_TERM_TIMEOUT_S", 2.0))
            stack.enter_context(mock.patch.object(rk, "RealNode", StubNode))
            stack.enter_context(mock.patch.dict(os.environ, {"FAKE_SERVER_BEHAVIOR": behavior}))
            for e in extra:
                stack.enter_context(e)
            out = stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
            if via_main:
                stack.enter_context(contextlib.redirect_stderr(io.StringIO()))
                rc = rk.main_for("stub-gate", suite, "d", str(self.tmp / "work"), pathlib.Path("/nonexistent"), argv)
            else:
                rc = rk.run_gate("stub-gate", suite, args)
        doc = json.loads(report.read_text()) if report.exists() else {}
        doc["stdout"] = out.getvalue()
        return rc, doc

    def test_clean_preflight(self) -> None:
        rc, doc = self.run_gate("clean")
        self.assertEqual((rc, doc["verdict"]), (0, rk.VERDICT_PREFLIGHT), doc["stdout"])
        self.assertFalse(doc["counts_for_gate"])
        self.assertIn("[1.37] real", [r["name"] for r in doc["results"] if r["status"] == rk.NOT_VERIFIED])
        self.assertEqual(doc["server_argv"][1:3], ["server", "--single-node"])
        self.assertIn("verdict=PREFLIGHT-PASS", doc["stdout"])
        self.assertNotIn("verdict=PASS", doc["stdout"])
        self.assertTrue(doc["run_dir_removed"])
        self.assertFalse(any((self.tmp / "work").iterdir()), "run directory removed after a clean run")

    def test_leak_fails(self) -> None:
        rc, doc = self.run_gate("leak")
        self.assertEqual((rc, doc["verdict"]), (1, rk.VERDICT_FAIL))
        self.assertTrue(any(f.startswith("leaked processes") for f in doc["teardown_failures"]), doc["teardown_failures"])

    def test_group_survivor_fails(self) -> None:
        rc, doc = self.run_gate("leak-group")
        self.assertEqual((rc, doc["verdict"]), (1, rk.VERDICT_FAIL), doc["teardown_failures"])
        self.assertTrue(doc["server_stop"]["survivors"], doc["server_stop"])
        self.assertTrue(any(f.startswith("server shutdown") and "outlived" in f for f in doc["teardown_failures"]), doc["teardown_failures"])

    def test_unclean_shutdown_fails(self) -> None:
        for behavior in ("exit1", "ignore-term"):
            rc, doc = self.run_gate(behavior)
            self.assertEqual((rc, doc["verdict"]), (1, rk.VERDICT_FAIL), behavior)
            self.assertTrue(any(f.startswith("server shutdown") for f in doc["teardown_failures"]), behavior)

    def test_crash_fails(self) -> None:
        rc, doc = self.run_gate("crash")
        self.assertEqual((rc, doc["verdict"]), (1, rk.VERDICT_FAIL))

    def test_failing_requirement_fails(self) -> None:
        rc, doc = self.run_gate("clean", fail_check=True)
        self.assertEqual((rc, doc["verdict"]), (1, rk.VERDICT_FAIL))

    # -- P1-1 end to end (node-local verdict with a stubbed node) -------------

    def test_node_local_full_matrix_is_pass(self) -> None:
        rc, doc = self.run_gate("clean", kubectl="", node_local=True)
        self.assertEqual((rc, doc["verdict"], doc["counts_for_gate"], doc["full_matrix"]), (0, rk.VERDICT_PASS, True, True), doc["stdout"])
        self.assertEqual(doc["inventory_errors"], [])
        self.assertIn("counts-for-gate=yes", doc["stdout"])

    def test_node_local_partial_matrix_is_partial_pass(self) -> None:
        rc, doc = self.run_gate("clean", kubectl="1.38", node_local=True)
        self.assertEqual((rc, doc["verdict"], doc["counts_for_gate"], doc["full_matrix"]), (0, rk.VERDICT_PARTIAL, False, False), doc["stdout"])
        self.assertIn("counts-for-gate=no", doc["stdout"])
        self.assertNotIn("verdict=PASS ", doc["stdout"])

    def test_node_local_missing_rows_fail(self) -> None:
        rc, doc = self.run_gate("clean", kubectl="", node_local=True, skip_slot="1.37")
        self.assertEqual((rc, doc["verdict"], doc["counts_for_gate"]), (1, rk.VERDICT_FAIL, False))
        self.assertIn("required row missing: '[1.37] works'", doc["inventory_errors"])

    # -- P1-8: run directory removal is part of the verdict -------------------

    def test_run_dir_removed_before_unlock_and_report(self) -> None:
        rc, doc = self.run_gate("clean", kubectl="", node_local=True)
        self.assertEqual(rc, 0)
        self.assertTrue(doc["run_dir_removed"])
        self.assertIs(StubNode.instances[-1].run_dir_existed_at_unlock, False, "removed before the node lock was released")

    def test_run_dir_removal_failure_fails_the_verdict(self) -> None:
        boom = mock.patch.object(rk.PinnedDir, "remove", lambda self: "rmdir(x): Permission denied")
        rc, doc = self.run_gate("clean", kubectl="", node_local=True, extra=(boom,))
        self.assertEqual((rc, doc["verdict"], doc["counts_for_gate"]), (1, rk.VERDICT_FAIL, False))
        self.assertIn("run directory: rmdir(x): Permission denied", doc["teardown_failures"])
        self.assertFalse(doc["run_dir_removed"])

    def test_untrusted_work_dir_refused(self) -> None:
        bad = self.tmp / "shared"
        bad.mkdir()
        bad.chmod(0o777)
        self.addCleanup(bad.chmod, 0o700)
        bins = tl.fake_bin_dir(self.tmp / "bin")
        with self.assertRaises(rk.GateError):
            rk.run_gate("stub-gate", StubSuite, parse(["--bin-dir", str(bins), "--work-dir", str(bad / "w"), "--kubectl", "1.37"]))
        self.assertEqual(os.listdir(bad), [], "nothing is created inside an untrusted directory")

    def test_symlinked_work_dir_refused_target_untouched(self) -> None:
        """R2 P1-6: `--work-dir` is walked from the supplied path; a symlink
        component is refused and nothing is created behind it."""
        real = self.tmp / "real"
        real.mkdir()
        link = self.tmp / "wl"
        os.symlink(real, link)
        bins = tl.fake_bin_dir(self.tmp / "bin")
        for wd in (link, link / "w", link / "w" / "x"):
            with self.subTest(work_dir=wd), self.assertRaisesRegex(rk.GateError, "symlinks are never followed"):
                rk.run_gate("stub-gate", StubSuite, parse(["--bin-dir", str(bins), "--work-dir", str(wd), "--kubectl", "1.37"]))
        self.assertEqual(os.listdir(real), [])

    # -- R2 P1-10: a signal during teardown never escapes `finally` -------------

    def test_signal_during_teardown_is_reported(self) -> None:
        for sig, code in ((signal.SIGTERM, 143), (signal.SIGINT, 130)):
            with self.subTest(sig=sig):
                rc, doc = self.run_gate("clean", close_signal=sig)
                self.assertEqual(rc, code, doc["stdout"])
                self.assertEqual((doc["verdict"], doc["counts_for_gate"], doc["interrupted_by_signal"]), (rk.VERDICT_FAIL, False, sig))
                rows = {r["name"]: r for r in doc["results"]}
                self.assertEqual(rows["interrupted"]["status"], rk.FAIL)
                self.assertIn("during teardown", rows["interrupted"]["detail"])
                self.assertEqual(doc["server_stop"]["how"] != "not-started", True, "teardown still stopped the server")
                self.assertIn("verdict=FAIL", doc["stdout"])
                self.assertEqual(signal.getsignal(signal.SIGTERM), signal.SIG_DFL)

    def test_signal_during_report_publication_republishes(self) -> None:
        real_stage = rk.stage_file
        sent: list[int] = []

        def stage(dest, data, *a, **kw):  # noqa: ANN001, ANN002, ANN003, ANN202
            if not sent:
                sent.append(1)
                os.kill(os.getpid(), signal.SIGTERM)
            return real_stage(dest, data, *a, **kw)

        rc, doc = self.run_gate("clean", extra=(mock.patch.object(rk, "stage_file", stage),))
        self.assertEqual(rc, 143)
        self.assertEqual((doc["verdict"], doc["interrupted_by_signal"]), (rk.VERDICT_FAIL, signal.SIGTERM))
        rows = {r["name"]: r for r in doc["results"]}
        self.assertIn("during report publication", rows["interrupted"]["detail"])

    def test_report_publication_failure_fails(self) -> None:
        boom = mock.patch.object(rk, "stage_file", mock.Mock(side_effect=OSError(errno.EROFS, "Read-only file system")))
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            rc, doc = self.run_gate("clean", extra=(boom,))
        self.assertEqual(rc, 1)
        self.assertNotIn("verdict", doc)
        self.assertIn("cannot publish the report", err.getvalue())

    # -- R3 P1-3: ONE commit point shared by the report file and the exit code ----

    def test_sigterm_during_first_publication_then_enospc_leaves_no_pass(self) -> None:
        """SIGTERM while the PASS report is being staged, ENOSPC while staging
        the FAIL one: nothing countable is ever on disk and the exit is 143."""
        real_stage = rk.stage_file
        staged: list[bytes] = []

        def stage(dest, data, *a, **kw):  # noqa: ANN001, ANN002, ANN003, ANN202
            staged.append(data)
            if len(staged) == 1:
                f = real_stage(dest, data, *a, **kw)  # fully written + fsynced temp ...
                os.kill(os.getpid(), signal.SIGTERM)  # ... then the signal, before the commit point
                return f
            raise OSError(errno.ENOSPC, "No space left on device")

        report = self.tmp / "report-clean.json"
        with contextlib.redirect_stderr(io.StringIO()):
            rc, doc = self.run_gate("clean", kubectl="", node_local=True, extra=(mock.patch.object(rk, "stage_file", stage),))
        self.assertEqual(rc, 143)
        self.assertEqual(len(staged), 2)
        self.assertEqual(json.loads(staged[0])["verdict"], rk.VERDICT_PASS)  # what was staged first ...
        self.assertEqual(json.loads(staged[1])["verdict"], rk.VERDICT_FAIL)  # ... re-judged after the signal
        self.assertFalse(report.exists(), "no PASS (nor anything) was ever committed")
        self.assertNotIn("verdict", doc)
        self.assertEqual([n for n in os.listdir(self.tmp) if n.endswith(".tmp")], [], "the staged PASS temp was discarded")

    def test_sigterm_during_first_publication_publishes_fail_once(self) -> None:
        real_commit = rk.StagedFile.commit
        commits: list[str] = []
        sent: list[int] = []
        real_stage = rk.stage_file

        def stage(dest, data, *a, **kw):  # noqa: ANN001, ANN002, ANN003, ANN202
            f = real_stage(dest, data, *a, **kw)
            if not sent:
                sent.append(1)
                os.kill(os.getpid(), signal.SIGTERM)
            return f

        def commit(self, *a, **kw):  # noqa: ANN001, ANN002, ANN003, ANN202
            done = real_commit(self, *a, **kw)
            if done:
                commits.append(self.dest)
            return done

        rc, doc = self.run_gate("clean", kubectl="", node_local=True,
                                extra=(mock.patch.object(rk, "stage_file", stage), mock.patch.object(rk.StagedFile, "commit", commit)))  # fmt: skip
        self.assertEqual(rc, 143)
        self.assertEqual(len(commits), 1, "published ONCE (the PASS was never renamed into place)")
        self.assertEqual((doc["verdict"], doc["counts_for_gate"], doc["interrupted_by_signal"]), (rk.VERDICT_FAIL, False, signal.SIGTERM))

    def test_signal_after_the_commit_point_is_absorbed(self) -> None:
        """A SIGTERM once `os.replace` AND the directory fsync succeeded is
        absorbed: the exit code matches the committed PASS, never 143 next to
        a PASS (or 0 next to a FAIL)."""
        real_commit = rk.StagedFile.commit

        def commit(self, *a, **kw):  # noqa: ANN001, ANN002, ANN003, ANN202
            done = real_commit(self, *a, **kw)
            os.kill(os.getpid(), signal.SIGTERM)
            time.sleep(0.05)
            return done

        rc, doc = self.run_gate("clean", kubectl="", node_local=True, extra=(mock.patch.object(rk.StagedFile, "commit", commit),))
        self.assertEqual((rc, doc["verdict"], doc["counts_for_gate"], doc["interrupted_by_signal"]), (0, rk.VERDICT_PASS, True, None))
        self.assertEqual(signal.getsignal(signal.SIGTERM), signal.SIG_DFL)

    # -- R4 P1-4: no signal is discarded before the publication commits ---------

    def test_signal_right_before_replace_is_never_absorbed(self) -> None:
        """SIGTERM delivered as `commit()` starts (before `os.replace`): SIGTERM
        is BLOCKED across the commit point, the pre-rename check sees it pending
        (`sigpending()`), the staged PASS is discarded, and the FAIL report is
        published with `interrupted_by_signal=15`, exit 143."""
        real_commit, real_replace = rk.StagedFile.commit, os.replace
        replaced: list[str] = []

        def commit(self, *a, **kw):  # noqa: ANN001, ANN002, ANN003, ANN202
            if not replaced:
                os.kill(os.getpid(), signal.SIGTERM)  # immediately before the commit point
            return real_commit(self, *a, **kw)

        def replace(src, dst, **kw):  # noqa: ANN001, ANN003, ANN202
            replaced.append(dst)
            return real_replace(src, dst, **kw)

        rc, doc = self.run_gate("clean", kubectl="", node_local=True,
                                extra=(mock.patch.object(rk.StagedFile, "commit", commit), mock.patch.object(rk.os, "replace", replace)))  # fmt: skip
        self.assertEqual((rc, doc["verdict"], doc["counts_for_gate"], doc["interrupted_by_signal"]), (143, rk.VERDICT_FAIL, False, signal.SIGTERM))
        self.assertEqual(len(replaced), 1, "only the FAIL report was ever renamed into place")
        self.assertIn("verdict=FAIL", doc["stdout"])
        self.assertEqual(signal.getsignal(signal.SIGTERM), signal.SIG_DFL)
        self.assertNotIn(signal.SIGTERM, signal.pthread_sigmask(signal.SIG_BLOCK, set()), "the mask is restored")

    def test_signal_during_a_failing_dir_fsync_is_reported(self) -> None:
        """SIGTERM delivered during a directory fsync that FAILS: the
        publication never committed, so the signal counts -- the recovery FAIL
        report carries `interrupted_by_signal=15` and the exit is 143."""
        real_fsync = os.fsync
        sent: list[int] = []

        def fsync(fd: int) -> None:
            if stat_is_dir(os.fstat(fd)) and not sent:
                sent.append(1)
                os.kill(os.getpid(), signal.SIGTERM)
                raise OSError(errno.EIO, "Input/output error")
            real_fsync(fd)

        with contextlib.redirect_stderr(io.StringIO()) as err:
            rc, doc = self.run_gate("clean", kubectl="", node_local=True, extra=(mock.patch.object(rk.os, "fsync", fsync),))
        self.assertEqual(rc, 143, err.getvalue())
        self.assertEqual((doc["verdict"], doc["counts_for_gate"], doc["interrupted_by_signal"]), (rk.VERDICT_FAIL, False, signal.SIGTERM))
        failed = {r["name"] for r in doc["results"] if r["status"] == rk.FAIL}
        self.assertTrue({"report publication", "interrupted"} <= failed, failed)
        self.assertIn("not durable", err.getvalue())

    # -- R4 P1-5: recovery goes through the PINNED report directory fd ----------

    def test_dir_fsync_failure_recovers_in_the_original_directory(self) -> None:
        """The report directory is rotated (renamed away, a fresh one put at its
        path) during the failing directory fsync: the FAIL report replaces the
        committed PASS in the ORIGINAL directory (via its pinned fd); nothing is
        written to the replacement, and no PASS is left anywhere."""
        rdir, rotated = self.tmp / "reports", self.tmp / "reports.rotated"
        rdir.mkdir()
        real_fsync = os.fsync
        sent: list[int] = []

        def fsync(fd: int) -> None:
            if stat_is_dir(os.fstat(fd)) and not sent:
                sent.append(1)
                os.rename(rdir, rotated)  # rotation while the rename is not durable yet
                rdir.mkdir()
                raise OSError(errno.EIO, "Input/output error")
            real_fsync(fd)

        with contextlib.redirect_stderr(io.StringIO()):
            rc, _doc = self.run_gate("clean", kubectl="", node_local=True, report_dir=rdir, extra=(mock.patch.object(rk.os, "fsync", fsync),))
        self.assertEqual(rc, 1)
        self.assertEqual(os.listdir(rdir), [], "nothing written into the replacement directory")
        self.assertEqual(os.listdir(rotated), ["report-clean.json"], "no temp left behind")
        doc = json.loads((rotated / "report-clean.json").read_text())
        self.assertEqual((doc["verdict"], doc["counts_for_gate"]), (rk.VERDICT_FAIL, False), "the PASS was replaced in place")
        self.assertIn("report publication", {r["name"] for r in doc["results"] if r["status"] == rk.FAIL})

    def test_recovery_never_touches_a_file_that_replaced_the_committed_one(self) -> None:
        """`replace_committed` / `retract_committed` act only while the name in
        the pinned directory is still the committed inode."""
        dest = self.tmp / "r.json"
        real_fsync = os.fsync

        def fsync(fd: int) -> None:
            if stat_is_dir(os.fstat(fd)):
                raise OSError(errno.EIO, "Input/output error")
            real_fsync(fd)

        with mock.patch.object(rk.os, "fsync", fsync), self.assertRaises(rk.ReportNotDurable) as cm:
            rk.stage_file(dest, b"PASS").commit()
        nd = cm.exception
        self.addCleanup(nd.close)
        self.assertGreaterEqual(nd.dfd, 0, "the pinned directory fd is handed to the recovery")
        os.unlink(dest)
        dest.write_bytes(b"someone else's")
        self.assertIn("no longer the committed file", rk.replace_committed(nd, b"FAIL") or "")
        self.assertIn("no longer the committed file", rk.retract_committed(nd) or "")
        self.assertEqual(dest.read_bytes(), b"someone else's")
        self.assertEqual(sorted(os.listdir(self.tmp)), ["r.json"])

    # -- R4 P1-6 / P1-7: the summary is the PUBLISHED verdict; output never decides the exit

    def test_staging_enospc_prints_fail_not_a_countable_pass(self) -> None:
        boom = mock.patch.object(rk, "stage_file", mock.Mock(side_effect=OSError(errno.ENOSPC, "No space left on device")))
        with contextlib.redirect_stderr(io.StringIO()):
            rc, doc = self.run_gate("clean", kubectl="", node_local=True, extra=(boom,))
        self.assertEqual(rc, 1)
        self.assertNotIn("verdict", doc)
        self.assertIn("verdict=FAIL counts-for-gate=no", doc["stdout"])
        self.assertNotIn("verdict=PASS", doc["stdout"])
        self.assertNotIn("counts-for-gate=yes", doc["stdout"])

    def test_closed_stdout_after_commit_keeps_the_committed_exit_code(self) -> None:
        """stdout is a pipe whose reader is gone: `finish_gate` durably writes
        PASS, every later diagnostic write fails with EPIPE, and the process
        still exits 0 (not an exception, not CPython's 120)."""
        report = self.tmp / "closed-stdout.json"
        script = self.tmp / "closed_stdout.py"
        script.write_text(textwrap_dedent(f"""
            import argparse, pathlib, sys, time
            sys.path.insert(0, {str(HERE)!r})
            import rk_release as rk
            g = rk.Gate("stub", rk.MODE_REAL)
            req = {{"setup": rk.ROW_PASS}}
            g.results.append(rk.CheckResult("setup", rk.PASS, "ok"))  # (Gate.check would print before the commit)
            args = argparse.Namespace(report={str(report)!r})
            sys.exit(rk.finish_gate("stub", args, g, rk.MODE_REAL, ["1.36", "1.37", "1.38"], req, True, [], None, {{}},
                                    [], [], pathlib.Path("/nonexistent"), True, None, time.monotonic()))
        """), encoding="utf-8")
        r, w = os.pipe()
        os.close(r)  # the reader is gone before anything is written
        try:
            p = subprocess.run([sys.executable, str(script)], stdout=w, stderr=subprocess.PIPE, timeout=60, check=False)
        finally:
            os.close(w)
        doc = json.loads(report.read_text())
        self.assertEqual((doc["verdict"], doc["counts_for_gate"]), (rk.VERDICT_PASS, True))
        self.assertEqual(p.returncode, 0, p.stderr.decode()[-2000:])
        # The in-process guarantee: `_emit` never raises on a broken stream.
        rr, ww = os.pipe()
        os.close(rr)
        broken = open(ww, "w", encoding="utf-8")  # noqa: SIM115
        with contextlib.redirect_stdout(broken):
            rk._emit("y" * 100000)
            rk._emit("again")
        with contextlib.suppress(OSError):
            broken.close()

    def test_signal_after_commit_through_main_for_keeps_the_committed_code(self) -> None:
        """No gap after `run_gate` returns either: `main_for`'s handler absorbs a
        post-commit signal, and SIGINT/SIGTERM stay ignored until exit."""
        before = {s: signal.getsignal(s) for s in (signal.SIGINT, signal.SIGTERM)}
        self.addCleanup(lambda: [signal.signal(s, h) for s, h in before.items()])
        real_run_gate = rk.run_gate

        def run_gate(*a, **kw):  # noqa: ANN002, ANN003, ANN202
            rc = real_run_gate(*a, **kw)
            os.kill(os.getpid(), signal.SIGTERM)  # after the guard was left
            time.sleep(0.05)
            return rc

        rc, doc = self.run_gate("clean", kubectl="", node_local=True, via_main=True, extra=(mock.patch.object(rk, "run_gate", run_gate),))
        self.assertEqual((rc, doc["verdict"], doc["counts_for_gate"]), (0, rk.VERDICT_PASS, True))
        self.assertEqual(signal.getsignal(signal.SIGTERM), signal.SIG_IGN, "left ignored until the process exits")

    # -- R3 P1-4: a failed directory fsync after os.replace is a failure ----------

    def test_dir_fsync_failure_never_leaves_a_pass(self) -> None:
        real_fsync = os.fsync

        def fsync(fd: int) -> None:
            if stat_is_dir(os.fstat(fd)):
                raise OSError(errno.EIO, "Input/output error")
            real_fsync(fd)

        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            rc, doc = self.run_gate("clean", kubectl="", node_local=True, extra=(mock.patch.object(rk.os, "fsync", fsync),))
        self.assertEqual(rc, 1)
        self.assertIn("not durable", err.getvalue())
        if "verdict" in doc:  # overwritten with the FAIL report (or removed)
            self.assertEqual((doc["verdict"], doc["counts_for_gate"]), (rk.VERDICT_FAIL, False))
            self.assertIn("report publication", {r["name"] for r in doc["results"] if r["status"] == rk.FAIL})

    def test_dir_fsync_failure_and_fail_overwrite_failure_removes_the_pass(self) -> None:
        real_fsync, real_stage = os.fsync, rk.stage_file
        stages: list[int] = []

        def fsync(fd: int) -> None:
            if stat_is_dir(os.fstat(fd)) and len(stages) == 1:
                raise OSError(errno.EIO, "Input/output error")
            real_fsync(fd)

        def stage(dest, data, *a, **kw):  # noqa: ANN001, ANN002, ANN003, ANN202
            stages.append(1)
            if len(stages) > 1:
                raise OSError(errno.ENOSPC, "No space left on device")
            return real_stage(dest, data, *a, **kw)

        with contextlib.redirect_stderr(io.StringIO()):
            rc, doc = self.run_gate("clean", kubectl="", node_local=True,
                                    extra=(mock.patch.object(rk.os, "fsync", fsync), mock.patch.object(rk, "stage_file", stage)))  # fmt: skip
        self.assertEqual(rc, 1)
        self.assertNotIn("verdict", doc, "the non-durable PASS was unlinked")

    # -- R3 P1-5: a renamed-away run directory is never certified as removed ------

    def test_run_dir_renamed_away_is_not_removed(self) -> None:
        moved = self.tmp / "moved-away"
        with contextlib.redirect_stderr(io.StringIO()):
            rc, doc = self.run_gate("clean", kubectl="", node_local=True, close_rename_to=moved)
        self.assertEqual((rc, doc["verdict"], doc["counts_for_gate"], doc["run_dir_removed"]), (1, rk.VERDICT_FAIL, False, False))
        self.assertTrue(moved.is_dir(), "the renamed directory still exists")
        self.assertTrue(any("renamed away" in f for f in doc["teardown_failures"]), doc["teardown_failures"])

    def test_main_for_delivers_a_signal_pending_from_the_build_hand_over(self) -> None:
        """`rk_release_build.py` execs the driver with SIGINT/SIGTERM blocked;
        `main_for` unblocks them only under its own handlers -> 143, not a crash."""
        before = signal.getsignal(signal.SIGTERM)
        old_mask = signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGTERM})
        self.addCleanup(signal.pthread_sigmask, signal.SIG_SETMASK, old_mask)
        signal.pthread_kill(threading.get_ident(), signal.SIGTERM)  # pending on this thread only
        with contextlib.redirect_stderr(io.StringIO()), contextlib.redirect_stdout(io.StringIO()):
            rc = rk.main_for("stub-gate", StubSuite, "d", str(self.tmp / "w"), pathlib.Path("/nonexistent"), ["--bin-dir", str(self.tmp / "none")])
        self.assertEqual(rc, 143)
        self.assertEqual(signal.getsignal(signal.SIGTERM), before)


@unittest.skipUnless(tl.have_openssl(), "openssl CLI needed for the mock mTLS server")
class LibProbeTests(TmpCase):
    def setUp(self) -> None:
        super().setUp()
        self.pki = tl.make_pki(self.tmp / "pki")

    def serve(self, handler) -> tuple[tl.MockServer, rk.Endpoint]:  # noqa: ANN001
        s = tl.MockServer(handler, self.pki)
        self.addCleanup(s.close)
        return s, s.endpoint(self.pki)

    def test_ws_exec_success_and_request_shape(self) -> None:
        s, ep = self.serve(tl.ws_exec_handler(b"ws-probe\n", 0))
        self.assertEqual(rk.probe_ws_exec(ep, "/api/v1/x/exec?command=echo", b"ws-probe\n", 0), [])
        method, path, hdrs = s.requests[0]
        self.assertEqual((method, path), ("GET", "/api/v1/x/exec?command=echo"))
        self.assertEqual(hdrs["sec-websocket-protocol"], ["v5.channel.k8s.io, v4.channel.k8s.io"])
        self.assertEqual(hdrs["upgrade"], ["websocket"])

    def test_ws_exec_exit_code(self) -> None:
        _, ep = self.serve(tl.ws_exec_handler(b"", 3))
        self.assertEqual(rk.probe_ws_exec(ep, "/x", b"", 3), [])
        self.assertTrue(rk.probe_ws_exec(ep, "/x", b"", 4))  # wrong exit code
        self.assertTrue(rk.probe_ws_exec(ep, "/x", b"", 0))

    def test_ws_exec_fragmented_with_ping(self) -> None:
        _, ep = self.serve(tl.ws_exec_handler(b"fragmented-output\n", 0, fragment=True))
        self.assertEqual(rk.probe_ws_exec(ep, "/x", b"fragmented-output\n", 0), [])

    def test_ws_exec_mutations_fail(self) -> None:
        cases = {
            "wrong protocol": tl.ws_exec_handler(b"a\n", protocol="v4.channel.k8s.io"),
            "bad accept": tl.ws_exec_handler(b"a\n", bad_accept=True),
            "403": tl.ws_exec_handler(b"a\n", status=403),
            "no status": tl.ws_exec_handler(b"a\n", send_status=False),
            "stdout on stderr": tl.ws_exec_handler(b"a\n", stdout_channel=2),
            "truncated stdout": tl.ws_exec_handler(b"a"),
        }
        for name, h in cases.items():
            _, ep = self.serve(h)
            self.assertTrue(rk.probe_ws_exec(ep, "/x", b"a\n", 0), name)

    def test_ws_masked_server_frame_is_a_protocol_error(self) -> None:
        _, ep = self.serve(tl.ws_exec_handler(b"a\n", masked=True))
        with self.assertRaisesRegex(rk.GateError, "masked"):
            rk.probe_ws_exec(ep, "/x", b"a\n", 0)

    def test_spdy(self) -> None:
        s, ep = self.serve(tl.spdy_handler())
        self.assertEqual(rk.probe_spdy(ep, "/x/exec", ["v4.channel.k8s.io", "v3.channel.k8s.io"], "v4.channel.k8s.io"), [])
        method, _, hdrs = s.requests[0]
        self.assertEqual(method, "POST")
        self.assertEqual(hdrs["x-stream-protocol-version"], ["v4.channel.k8s.io", "v3.channel.k8s.io"])
        for h in (tl.spdy_handler(status=400), tl.spdy_handler(upgrade="websocket"), tl.spdy_handler(protocol="v3.channel.k8s.io")):
            _, ep = self.serve(h)
            self.assertTrue(rk.probe_spdy(ep, "/x", ["v4.channel.k8s.io"], "v4.channel.k8s.io"))

    def test_ws_handshake(self) -> None:
        _, ep = self.serve(tl.ws_handshake_handler("SPDY/3.1+portforward.k8s.io"))
        self.assertEqual(rk.probe_ws_handshake(ep, "/pf", ["SPDY/3.1+portforward.k8s.io"], "SPDY/3.1+portforward.k8s.io"), [])
        _, ep = self.serve(tl.ws_handshake_handler("portforward.k8s.io"))
        self.assertTrue(rk.probe_ws_handshake(ep, "/pf", ["SPDY/3.1+portforward.k8s.io"], "SPDY/3.1+portforward.k8s.io"))

    def test_endpoint_from_kubeconfig_mtls(self) -> None:
        s, _ = self.serve(tl.ws_exec_handler(b"x\n", 0))
        view = tl.kubeconfig_view(self.pki, s.port)
        k = tl.ScriptedKubectl(lambda args, t, stdin: (0, json.dumps(view), "") if tl.has(args, "config", "view") else (1, "", "?"), home=self.tmp)
        ep = rk.endpoint_from_kubeconfig(k, self.tmp / "secrets")
        self.assertEqual((ep.host, ep.port), ("127.0.0.1", s.port))
        self.assertEqual(rk.probe_ws_exec(ep, "/x", b"x\n", 0), [])
        self.assertEqual(oct(os.stat(self.tmp / "secrets" / "client-key.pem").st_mode & 0o777), "0o600")
        # Without the client certificate the mutual-TLS server refuses the handshake.
        bare = rk.Endpoint("127.0.0.1", s.port, __import__("ssl").create_default_context(cafile=str(self.pki["ca.pem"])))
        with self.assertRaises((OSError, rk.GateError)):
            rk.probe_ws_exec(bare, "/x", b"x\n", 0)


class LibPtyTests(TmpCase):
    def test_initial_size_and_exit_code(self) -> None:
        script = tl.tty_script(self.tmp)
        env = dict(os.environ)
        rc, out, _ = rk.run_pty([sys.executable, str(script), "exec", "-it", "p", "--", "stty", "size"], env, self.tmp, (31, 97))
        self.assertEqual((rc, out), (0, "31 97\n"))
        rc, _, err = rk.run_pty([sys.executable, str(script), "exec", "-it", "p", "--", "sh", "-c", "exit 5"], env, self.tmp, (31, 97))
        self.assertEqual(rc, 5)

    def test_resize_mid_session(self) -> None:
        script = tl.tty_script(self.tmp)
        steps = [("expect", r"# ", 10), ("send", b"stty size\n"), ("expect", r"31 97\n", 10), ("resize", 45, 140),
                 ("send", b"stty size\n"), ("expect", r"45 140\n", 10), ("send", b"exit 5\n")]  # fmt: skip
        rc, out, _ = rk.run_pty([sys.executable, str(script), "sh"], dict(os.environ), self.tmp, (31, 97), steps)
        self.assertEqual(rc, 5)
        self.assertLess(out.index("31 97\n"), out.index("45 140\n"))

    def test_lingering_stderr_writer_is_an_incomplete_capture(self) -> None:
        """R4 P1-8: the child exits 0 but a descendant keeps stderr open past
        the drain: `run_pty` returns RC_CAPTURE_INCOMPLETE (exit_rc kept), so
        neither the TTY-size judge nor anything else can pass on it."""
        # The grandchild escapes the session (no SIGHUP / group kill) BEFORE the child exits (pipe handshake).
        code = ("import os, sys, time\nprint('31 97', flush=True)\nr, w = os.pipe()\n"
                "if os.fork() == 0:\n    os.setsid(); fd = os.open(os.devnull, os.O_RDWR)\n    os.dup2(fd, 0); os.dup2(fd, 1)\n"
                "    os.write(w, b'x'); time.sleep(3); sys.stderr.write('late\\n'); os._exit(0)\nos.read(r, 1)\nos._exit(0)\n")  # fmt: skip
        with mock.patch.object(rk, "PIPE_DRAIN_S", 0.3):
            res = rk.run_pty([sys.executable, "-c", code], dict(os.environ), self.tmp, (31, 97), timeout=20)
        rc, out, _ = res
        self.assertEqual((rc, res.exit_rc, res.stderr_complete), (rk.RC_CAPTURE_INCOMPLETE, 0, False))
        self.assertEqual(out, "31 97\n")
        sys.path.insert(0, str(REPO / "tools" / "kubectl-exec-attach-cp"))
        import exec_release as er

        self.assertTrue(er.judge_tty_size(rc, out, (31, 97)), "the TTY row never passes on an incomplete capture")

    def test_expect_timeout_raises(self) -> None:
        script = tl.tty_script(self.tmp)
        steps = [("expect", r"# ", 10), ("send", b"stty size\n"), ("expect", r"99 99\n", 1)]
        with self.assertRaisesRegex(rk.GateError, "did not see"):
            rk.run_pty([sys.executable, str(script), "sh"], dict(os.environ), self.tmp, (31, 97), steps, timeout=10)


class LibMiscTests(TmpCase):
    def test_random_file_digest(self) -> None:
        p = self.tmp / "r.bin"
        sha = rk.write_random_file(p, 3 * 1024 * 1024 + 5)
        self.assertEqual(rk.sha256_file(p), (3 * 1024 * 1024 + 5, sha))
        self.assertEqual(oct(p.stat().st_mode & 0o777), "0o600")

    def test_image_layout(self) -> None:
        bb = self.tmp / "busybox"
        bb.write_bytes(b"\x7fELF-not-really")
        digest = rk.build_image_layout(bb, self.tmp / "img", {"www/index.html": b"hi\n", "www/cgi-bin/rv": rk.ExecutableFile(b"#!/bin/sh\n")})
        man = (self.tmp / "img" / "manifest.json").read_bytes()
        self.assertEqual(digest, "sha256:" + __import__("hashlib").sha256(man).hexdigest())
        layer_digest = json.loads(man)["layers"][0]["digest"].split(":")[1]
        with tarfile.open(self.tmp / "img" / "blobs" / "sha256" / layer_digest) as tf:
            names = set(tf.getnames())
            self.assertTrue({"bin/busybox", "bin/tar", "bin/stty", "bin/sha256sum", "bin/httpd", "www/index.html"} <= names)
            self.assertEqual(tf.getmember("bin/tar").linkname, "busybox")
            self.assertEqual(tf.getmember("www/index.html").mode, 0o644)
            self.assertEqual(tf.getmember("www/cgi-bin/rv").mode, 0o755)

    def test_http_and_echo_helpers(self) -> None:
        h = tl.HttpBackend({"/": (200, b"body\n")})
        self.addCleanup(h.close)
        self.assertEqual(rk.http_get("127.0.0.1", h.port, "/"), (200, b"body\n"))
        self.assertEqual(rk.http_get("127.0.0.1", h.port, "/x")[0], 404)
        e = tl.EchoBackend()
        self.addCleanup(e.close)
        data = os.urandom(300_000)
        self.assertEqual(rk.tcp_echo("127.0.0.1", e.port, data), data)

    def test_private_dir_refuses_unsafe_parent(self) -> None:
        unsafe = self.tmp / "unsafe"
        unsafe.mkdir()
        unsafe.chmod(0o777)
        with self.assertRaises(rk.GateError):
            rk.private_dir(unsafe, "x-")
        unsafe.chmod(0o1777)
        d = rk.private_dir(unsafe, "x-")
        self.assertEqual(oct(d.stat().st_mode & 0o777), "0o700")

    def test_ws_frame_roundtrip(self) -> None:
        payload = b"\x01" + b"z" * 70000
        self.assertEqual(tl.frame_payloads(rk.ws_frame(2, payload)), [payload])
        self.assertEqual(struct.unpack("!B", rk.ws_frame(8, b"")[:1])[0], 0x88)

    def test_bg_and_run_timeouts(self) -> None:
        k = rk.Kubectl(pathlib.Path("/bin/sh"), "1.37", "v", self.tmp / "kc", self.tmp)
        r = k.run("-c", "echo out; echo err >&2; exit 3")
        self.assertEqual((r.rc, r.stdout, r.err), (3, "out\n", "err\n"))
        self.assertEqual(k.run("-c", "sleep 30", timeout=0.5).rc, 124)
        b = k.bg("-c", "echo ready; exec sleep 30")
        b.wait_for(lambda t: "ready" in t, "ready", timeout=10)
        self.assertTrue(b.alive())
        b.stop(signal.SIGINT)
        self.assertFalse(b.alive())
        b2 = k.bg("-c", "exit 4")
        with self.assertRaisesRegex(rk.GateError, "exited rc=4"):
            b2.wait_for(lambda t: "never" in t, "never", timeout=10)
        b2.stop()

    # -- P1-11: stop() is idempotent; a reaped group is never signalled again --

    def test_bg_stop_is_idempotent(self) -> None:
        k = rk.Kubectl(pathlib.Path("/bin/sh"), "1.37", "v", self.tmp / "kc", self.tmp)
        b = k.bg("-c", "echo ready; exec sleep 30")
        b.wait_for(lambda t: "ready" in t, "ready", timeout=10)
        rc = b.stop(signal.SIGINT)
        self.assertIsNotNone(b.proc.returncode)
        with mock.patch.object(rk.os, "killpg") as killpg, mock.patch.object(rk.os, "kill") as kill:
            self.assertEqual(b.stop(signal.SIGKILL), rc)
            k.stop_all_bg()  # the teardown path after a requirement already stopped it
            rk.stop_group(b.proc, signal.SIGKILL)
        killpg.assert_not_called()
        kill.assert_not_called()
        self.assertEqual(k.bg_procs, [])

    def test_run_signals_group_only_while_leader_unreaped(self) -> None:
        """R2 P1-9: the group is ALWAYS signalled before the leader is reaped,
        and never after (an unreaped leader pins its PGID)."""
        k = rk.Kubectl(pathlib.Path("/bin/sh"), "1.37", "v", self.tmp / "kc", self.tmp)
        real_killpg = os.killpg
        calls: list[tuple[int, bool]] = []

        def spy(pid: int, sig: int) -> None:
            calls.append((pid, rk.read_proc(pid) is not None))  # unreaped (running or zombie) leader
            real_killpg(pid, sig)

        with mock.patch.object(rk.os, "killpg", spy):
            r = k.run("-c", "exit 0")
        self.assertEqual(r.rc, 0)
        self.assertTrue(calls, "the group is signalled before the leader is reaped")
        self.assertTrue(all(unreaped for _, unreaped in calls), calls)

    def test_run_leader_exits_while_group_member_holds_stdout(self) -> None:
        """R2 P1-9: kubectl exits, a grandchild in its group keeps stdout open:
        run() returns promptly with the output and the grandchild is killed."""
        k = rk.Kubectl(pathlib.Path("/bin/sh"), "1.37", "v", self.tmp / "kc", self.tmp)
        t0 = time.monotonic()
        r = k.run("-c", "sleep 60 & echo $!; exit 0", timeout=30)
        self.assertLess(time.monotonic() - t0, 10)
        self.assertEqual(r.rc, 0)
        member = int(r.stdout.split()[0])
        self.addCleanup(kill_quiet, member)
        assert_gone(self, member, "group member holding stdout")

    def test_run_escaped_descendant_holding_stdout_is_bounded(self) -> None:
        """A setsid()-escaped descendant (not killable via the group) holding
        stdout cannot hang run(): the pipe drain is bounded."""
        k = rk.Kubectl(pathlib.Path("/bin/sh"), "1.37", "v", self.tmp / "kc", self.tmp)
        py = f"import os, time; os.setsid(); print(os.getpid(), flush=True); time.sleep(60)"
        with mock.patch.object(rk, "PIPE_DRAIN_S", 0.5):
            t0 = time.monotonic()
            r = k.run("-c", f"{sys.executable} -c '{py}' & sleep 0.5; exit 7", timeout=30)
            took = time.monotonic() - t0
        escaped = int(r.stdout.split()[0])
        self.addCleanup(kill_quiet, escaped)
        # R3 P1-9: the drain timed out, so the capture is flagged incomplete.
        self.assertEqual((r.rc, r.exit_rc, r.stdout_complete, r.drain_timed_out), (rk.RC_CAPTURE_INCOMPLETE, 7, False, True))
        self.assertLess(took, 10)

    def test_run_delayed_writer_past_the_drain_is_incomplete_not_rc0(self) -> None:
        """R3 P1-9: kubectl exits 0 while an escaped writer still holds stdout
        and writes more after PIPE_DRAIN_S: the truncated output is NEVER an
        rc-0 result -- `rc` is RC_CAPTURE_INCOMPLETE and `ok()` fails."""
        k = rk.Kubectl(pathlib.Path("/bin/sh"), "1.37", "v", self.tmp / "kc", self.tmp)
        py = "import os, sys, time; os.setsid(); print(os.getpid(), flush=True); time.sleep(1.5); print('late-tail', flush=True); time.sleep(30)"
        script = f'{sys.executable} -c "{py}" & sleep 0.3; echo early; exit 0'
        with mock.patch.object(rk, "PIPE_DRAIN_S", 0.5):
            r = k.run("-c", script, timeout=30)
            self.addCleanup(kill_quiet, int(r.stdout.split()[0]))
            self.assertIn("early", r.stdout)
            self.assertNotIn("late-tail", r.stdout)
            self.assertEqual((r.exit_rc, r.rc, r.stdout_complete, r.drain_timed_out), (0, rk.RC_CAPTURE_INCOMPLETE, False, True))
            self.assertIn("INCOMPLETE CAPTURE", r.brief())
            with mock.patch.object(k, "run", return_value=r), self.assertRaisesRegex(rk.GateError, "INCOMPLETE CAPTURE"):
                k.ok("-c", script, timeout=30)
        # A complete capture keeps its rc and is flagged complete.
        r = k.run("-c", "echo all; exit 0", timeout=30)
        self.assertEqual((r.rc, r.exit_rc, r.stdout, r.drain_timed_out), (0, 0, "all\n", False))

    def test_bg_alive_never_reaps_and_stop_kills_group(self) -> None:
        """R2 P1-9: BgProc.alive() peeks (waitid WNOWAIT) and never reaps; stop()
        signals the still-pinned group before reaping, with a bounded drain."""
        k = rk.Kubectl(pathlib.Path("/bin/sh"), "1.37", "v", self.tmp / "kc", self.tmp)
        b = k.bg("-c", "sleep 60 & echo $!; exit 5")
        deadline = time.monotonic() + 10
        while (b.alive() or not b.stdout().strip()) and time.monotonic() < deadline:
            time.sleep(0.05)
        self.assertFalse(b.alive())
        self.assertEqual(b.exit_status(), 5)
        self.assertIsNone(b.proc.returncode, "alive()/exit_status() must not reap the leader")
        member = int(b.stdout().split()[0])
        self.addCleanup(kill_quiet, member)
        info = rk.read_proc(member)
        self.assertTrue(info is not None and info.state not in ("Z", "X"), "the group member outlives the leader")
        with mock.patch.object(rk, "PIPE_DRAIN_S", 1.0):
            t0 = time.monotonic()
            self.assertEqual(b.stop(), 5)
            self.assertLess(time.monotonic() - t0, 10)
        assert_gone(self, member, "group member")

    # -- R2 P1-6: --work-dir walked through directory fds -------------------------

    def test_work_dir_walk_creates_and_verifies(self) -> None:
        target = self.tmp / "a" / "b" / "c"
        path, fd = rk.open_or_create_trusted_dir(target)
        os.close(fd)
        self.assertEqual(path, target)
        for d in (self.tmp / "a", self.tmp / "a" / "b", target):
            st = os.lstat(d)
            self.assertTrue(stat_is_dir(st), d)
            self.assertEqual(st.st_mode & 0o077, 0, d)
        path, fd = rk.open_or_create_trusted_dir(target)  # existing: reopened
        os.close(fd)
        with mock.patch.object(rk.os, "getcwd", return_value=str(self.tmp)):
            path, fd = rk.open_or_create_trusted_dir("rel/w")
        os.close(fd)
        self.assertEqual(path, self.tmp / "rel" / "w")
        self.assertTrue((self.tmp / "rel" / "w").is_dir())

    def test_work_dir_symlink_component_refused_target_untouched(self) -> None:
        victim = self.tmp / "victim"
        victim.mkdir()
        (victim / "keep").write_text("x")
        before = (sorted(os.listdir(victim)), os.stat(victim).st_mtime_ns)
        link = self.tmp / "link"
        os.symlink(victim, link)
        for p in (link, link / "w", link / "w" / "deeper"):
            with self.subTest(path=p), self.assertRaisesRegex(rk.GateError, "symlinks are never followed"):
                rk.open_or_create_trusted_dir(p)
        self.assertEqual((sorted(os.listdir(victim)), os.stat(victim).st_mtime_ns), before)
        dangling = self.tmp / "dangling"
        os.symlink(self.tmp / "nowhere", dangling)
        for p in (dangling, dangling / "w"):
            with self.subTest(path=p), self.assertRaises(rk.GateError):
                rk.open_or_create_trusted_dir(p)
        self.assertFalse(os.path.lexists(self.tmp / "nowhere"), "a dangling symlink's target is never created")
        f = self.tmp / "file"
        f.write_text("x")
        with self.assertRaises(rk.GateError):
            rk.open_or_create_trusted_dir(f / "w")

    def test_work_dir_dot_components_and_untrusted_parents_refused(self) -> None:
        for raw in (f"{self.tmp}/a/../b", f"{self.tmp}/./b", f"{self.tmp}/b/..", ""):
            with self.subTest(raw=raw), self.assertRaises(rk.GateError):
                rk.open_or_create_trusted_dir(raw)
        self.assertFalse(os.path.lexists(self.tmp / "a") or os.path.lexists(self.tmp / "b"))
        shared = self.tmp / "shared"
        shared.mkdir()
        shared.chmod(0o777)
        self.addCleanup(shared.chmod, 0o700)
        with self.assertRaisesRegex(rk.GateError, "group/other-writable"):
            rk.open_or_create_trusted_dir(shared / "w" / "x")
        self.assertEqual(os.listdir(shared), [])

    # -- R2 P1-7: atomic report publication --------------------------------------

    def test_atomic_publish(self) -> None:
        dest = self.tmp / "r.json"
        rk.atomic_publish(dest, b"one")
        self.assertEqual(dest.read_bytes(), b"one")
        rk.atomic_publish(str(dest), b"two")
        self.assertEqual(dest.read_bytes(), b"two")
        self.assertEqual(os.listdir(self.tmp), ["r.json"])
        with self.assertRaises(rk.GateError):
            rk.atomic_publish(str(self.tmp) + "/", b"x")

    def test_atomic_publish_never_follows_a_planted_symlink(self) -> None:
        victim = self.tmp / "victim"
        victim.write_bytes(b"precious")
        dest = self.tmp / "report.json"
        os.symlink(victim, dest)
        rk.atomic_publish(dest, b"report")
        self.assertEqual(victim.read_bytes(), b"precious")
        self.assertFalse(dest.is_symlink())
        self.assertEqual(dest.read_bytes(), b"report")
        dangling = self.tmp / "r2.json"
        os.symlink(self.tmp / "created-by-follow", dangling)
        rk.atomic_publish(dangling, b"x")
        self.assertFalse(os.path.lexists(self.tmp / "created-by-follow"))
        # A pre-planted temp name (symlink) is never opened: O_EXCL|O_NOFOLLOW skips to a fresh name.
        planted = self.tmp / ".r3.json.aaaaaaaaaaaaaaaa.tmp"
        os.symlink(victim, planted)
        with mock.patch.object(rk.secrets, "token_hex", side_effect=["aaaaaaaaaaaaaaaa", "bbbbbbbbbbbbbbbb"]):
            rk.atomic_publish(self.tmp / "r3.json", b"three")
        self.assertEqual((self.tmp / "r3.json").read_bytes(), b"three")
        self.assertEqual(victim.read_bytes(), b"precious")
        self.assertTrue(planted.is_symlink())

    def test_atomic_publish_short_writes_and_failures(self) -> None:
        dest = self.tmp / "r.json"
        data = os.urandom(100_000)
        calls: list[int] = []

        def short(fd: int, view: memoryview) -> int:
            calls.append(len(view))
            return os.write(fd, view[:7])

        rk.atomic_publish(dest, data, write=short)
        self.assertEqual(dest.read_bytes(), data)
        self.assertGreater(len(calls), 1000)

        def partial_then(exc: BaseException):  # noqa: ANN202
            n = [0]

            def w(fd: int, view: memoryview) -> int:
                n[0] += 1
                if n[0] > 2:
                    raise exc
                return os.write(fd, view[:1000])

            return w

        cases = {
            "zero progress": lambda fd, view: 0,
            "ENOSPC": partial_then(OSError(errno.ENOSPC, "No space left on device")),
            "EIO": partial_then(OSError(errno.EIO, "I/O error")),
            "signal mid-write": partial_then(rk.Interrupted(signal.SIGTERM)),
        }
        for name, w in cases.items():
            dest.write_bytes(b"old")
            with self.subTest(name), self.assertRaises((OSError, rk.Interrupted)):
                rk.atomic_publish(dest, data, write=w)
            self.assertEqual(dest.read_bytes(), b"old", name)
            self.assertEqual(os.listdir(self.tmp), ["r.json"], f"{name}: no temp file left behind")
        # R3 P1-4: the directory open and the post-rename directory fsync propagate.
        with self.assertRaises(FileNotFoundError):
            rk.atomic_publish(self.tmp / "missing-dir" / "r.json", b"x")
        real_fsync = os.fsync

        def fsync(fd: int) -> None:
            if stat_is_dir(os.fstat(fd)):
                raise OSError(errno.EIO, "Input/output error")
            real_fsync(fd)

        with mock.patch.object(rk.os, "fsync", fsync), self.assertRaises(rk.ReportNotDurable) as cm:
            rk.atomic_publish(dest, b"new")
        self.assertTrue(cm.exception.replaced)
        self.assertEqual(cm.exception.errno, errno.EIO)
        self.assertEqual(rk.retract_file(dest), None)
        self.assertFalse(dest.exists())
        self.assertEqual(rk.retract_file(dest), None)  # already gone
        dest.write_bytes(b"old")
        d = self.tmp / "dir.json"  # os.replace onto a non-empty directory fails
        d.mkdir()
        (d / "x").write_text("x")
        with self.assertRaises(OSError):
            rk.atomic_publish(d, b"y")
        self.assertEqual(sorted(os.listdir(self.tmp)), ["dir.json", "r.json"])

    def test_stop_group_kills_outliving_members_before_reaping(self) -> None:
        # The leader exits at once, a group member keeps running: the member is
        # killed while the leader is still an unreaped zombie (PGID pinned).
        p = rk.spawn(["/bin/sh", "-c", "sleep 30 & echo $!; exit 0"], stdout=subprocess.PIPE)
        member = int(p.stdout.readline())
        p.stdout.close()
        self.assertIsNotNone(rk.wait_exit_nowait(p, 10))
        self.assertIsNone(p.returncode, "peek_exit never reaps")
        rk.stop_group(p, signal.SIGINT)
        self.assertEqual(p.returncode, 0)
        deadline = time.monotonic() + 5
        info = rk.read_proc(member)
        while info is not None and info.state not in ("Z", "X") and time.monotonic() < deadline:
            time.sleep(0.05)
            info = rk.read_proc(member)
        self.assertTrue(info is None or info.state in ("Z", "X"))

    # -- P1-8: pinned run directory -----------------------------------------------

    def test_pinned_dir_create_verify_remove(self) -> None:
        pin = rk.PinnedDir.create(self.tmp, "pin-")
        st = os.lstat(pin.path)
        self.assertEqual((pin.dev, pin.ino), (st.st_dev, st.st_ino))
        self.assertEqual(oct(st.st_mode & 0o777), "0o700")
        self.assertIsNone(pin.verify())
        (pin.path / "a" / "b").mkdir(parents=True)
        (pin.path / "a" / "b" / "f").write_text("x")
        self.assertIsNone(pin.remove())
        self.assertFalse(os.path.lexists(pin.path))
        self.assertIsNone(pin.remove())  # already gone

    def test_pinned_dir_replaced_is_never_deleted(self) -> None:
        pin = rk.PinnedDir.create(self.tmp, "pin-")
        self.addCleanup(pin.close)
        os.rename(pin.path, self.tmp / "moved")
        pin.path.mkdir()  # an impostor at the same path
        (pin.path / "precious").write_text("not ours")
        self.assertIn("was replaced", pin.verify() or "")
        self.assertIn("refusing to delete", pin.remove() or "")
        self.assertTrue((pin.path / "precious").exists(), "the impostor was left alone")

    def test_pinned_dir_symlink_swap_is_never_followed(self) -> None:
        pin = rk.PinnedDir.create(self.tmp, "pin-")
        self.addCleanup(pin.close)
        victim = self.tmp / "victim"
        victim.mkdir()
        (victim / "precious").write_text("x")
        os.rename(pin.path, self.tmp / "moved")
        os.symlink(victim, pin.path)
        self.assertIn("no longer a directory", pin.verify() or "")
        self.assertTrue(pin.remove())
        self.assertTrue((victim / "precious").exists())
        self.assertIn("not unmounting beneath", rk.unmount_beneath([pin]) or "")

    def test_pinned_dir_untrusted_ancestors(self) -> None:
        shared = self.tmp / "shared"
        shared.mkdir()
        shared.chmod(0o777)
        self.addCleanup(shared.chmod, 0o700)
        (shared / "deep").mkdir()
        for parent in (shared, shared / "deep"):
            with self.subTest(parent=parent), self.assertRaisesRegex(rk.GateError, "group/other-writable"):
                rk.PinnedDir.create(parent, "x-")
        shared.chmod(0o700)
        pin = rk.PinnedDir.create(shared / "deep", "x-")
        shared.chmod(0o777)  # an ancestor became untrusted after creation
        self.assertIn("group/other-writable", pin.verify() or "")
        self.assertIn("refusing to delete", pin.remove() or "")
        self.assertTrue(pin.path.exists())
        shared.chmod(0o700)
        link = self.tmp / "link"
        os.symlink(shared, link)
        with self.assertRaises(rk.GateError):
            rk.open_trusted_dir(link)  # a symlink component is never followed
        with self.assertRaises(rk.GateError):
            rk.open_trusted_dir("relative/path")

    # -- R3 P1-5: pinned fds, mount ids, st_nlink == 0 ---------------------------

    def test_pinned_dir_holds_fds_and_proves_removal(self) -> None:
        pin = rk.PinnedDir.create(self.tmp, "pin-")
        self.addCleanup(pin.close)
        self.assertGreaterEqual(pin.dir_fd, 0)
        self.assertGreaterEqual(pin.parent_fd, 0)
        self.assertEqual(pin.mnt_id, rk.fd_mount_id(pin.dir_fd))
        (pin.path / "x" / "y").mkdir(parents=True)
        (pin.path / "x" / "y" / "f").write_text("x")
        os.symlink("/", pin.path / "x" / "root-link")  # never followed
        self.assertIsNone(pin.remove())
        self.assertTrue(pin.removed)
        self.assertEqual((pin.dir_fd, pin.parent_fd), (-1, -1), "fds released once removal was proven")
        self.assertFalse(os.path.lexists(pin.path))

    def test_pinned_dir_renamed_away_is_a_failure(self) -> None:
        pin = rk.PinnedDir.create(self.tmp, "pin-")
        self.addCleanup(pin.close)
        (pin.path / "keep").write_text("x")
        moved = self.tmp / "moved"
        os.rename(pin.path, moved)
        self.assertIn("renamed away", pin.verify() or "")
        problem = pin.remove()
        self.assertIn("renamed away", problem or "")
        self.assertFalse(pin.removed)
        self.assertTrue((moved / "keep").exists(), "nothing deleted behind a moved directory")
        self.assertIn("renamed away", rk.unmount_beneath([pin]) or "")

    def test_pinned_dir_never_crosses_a_mount(self) -> None:
        pin = rk.PinnedDir.create(self.tmp, "pin-")
        self.addCleanup(pin.close)
        (pin.path / "mnt" / "deep").mkdir(parents=True)
        (pin.path / "mnt" / "deep" / "precious").write_text("x")
        real = rk.fd_mount_id
        for name, fake in (
            ("another mount", lambda fd: real(fd) + 1),
            ("unreadable mount id", lambda fd: (_ for _ in ()).throw(rk.GateError("cannot read the mount id"))),
        ):
            with self.subTest(name), mock.patch.object(rk, "fd_mount_id", fake):
                problem = pin.remove()
                self.assertIsNotNone(problem)
                self.assertRegex(problem or "", "another mount|fail closed")
                self.assertTrue((pin.path / "mnt" / "deep" / "precious").exists(), "never descended")
                self.assertFalse(pin.removed)
        self.assertIsNone(pin.remove())

    def test_pinned_dir_removal_needs_nlink_zero(self) -> None:
        pin = rk.PinnedDir.create(self.tmp, "pin-")
        self.addCleanup(pin.close)
        real_rmdir = os.rmdir

        def rmdir(path, *a, dir_fd=None, **kw):  # noqa: ANN001, ANN002, ANN003, ANN202
            if path == pin.path.name:
                return None  # "succeeds" without removing anything
            return real_rmdir(path, *a, dir_fd=dir_fd, **kw)

        with mock.patch.object(rk.os, "rmdir", rmdir):
            problem = pin.remove()
        self.assertIn("still exists after removal (pinned directory st_nlink=", problem or "")
        self.assertFalse(pin.removed)
        self.assertIsNone(pin.remove())
        self.assertTrue(pin.removed)

    def test_pinned_dir_never_rmdirs_a_replacement_child(self) -> None:
        """R4 P1-11: an emptied child renamed away with an empty replacement put
        at its name -- before the identity check, or inside the `rmdir` itself
        -- never counts as removed: the cleanup FAILS and the original child
        survives (the replacement is untouched when swapped before the check)."""
        for when in ("before-check", "inside-rmdir"):
            with self.subTest(when=when):
                base = self.tmp / when
                base.mkdir()
                pin = rk.PinnedDir.create(base, "pin-")
                (pin.path / "child").mkdir()
                child_ino = os.stat(pin.path / "child").st_ino
                stolen = base / "stolen"
                real_listdir, real_rmdir = rk.listdir_fd, os.rmdir

                def swap() -> None:
                    os.rename(pin.path / "child", stolen)
                    (pin.path / "child").mkdir()
                    (pin.path / "child" / "keep").mkdir()  # marks the replacement (removed only as a whole)
                    os.rmdir(pin.path / "child" / "keep")

                def listdir(fd: int, when=when) -> list[str]:  # noqa: ANN001
                    names = real_listdir(fd)
                    if when == "before-check" and os.fstat(fd).st_ino == child_ino and not stolen.exists():
                        swap()  # the emptied child is renamed away before its rmdir
                    return names

                def rmdir(path, *, dir_fd=None, when=when):  # noqa: ANN001, ANN202
                    if when == "inside-rmdir" and path == "child" and not stolen.exists():
                        swap()
                    return real_rmdir(path, dir_fd=dir_fd)

                with mock.patch.object(rk, "listdir_fd", listdir), mock.patch.object(rk.os, "rmdir", rmdir):
                    problem = pin.remove()
                self.assertIsNotNone(problem, "cleanup must not certify success")
                self.assertTrue(stolen.is_dir(), "the original child still exists")
                self.assertFalse(pin.removed)
                if when == "before-check":
                    self.assertTrue((pin.path / "child").is_dir(), "the replacement is untouched")
                    self.assertIn("was replaced", problem or "")
                else:
                    self.assertIn("did not remove the pinned child", problem or "")
                pin.close()

    def test_bg_stop_records_an_incomplete_capture(self) -> None:
        """R4 P1-8: a background kubectl whose stderr outlives the drain is
        `capture_complete=False` after `stop()`, and `bg_capture_errors` fails it."""
        code = ("import os, sys, time\nr, w = os.pipe()\n"
                "if os.fork() == 0:\n    os.setsid(); os.write(w, b'%d' % os.getpid()); time.sleep(60); os._exit(0)\n"
                "h = os.read(r, 32).decode(); print(f'holder {h} Forwarding from 127.0.0.1:1 -> 8080', flush=True); time.sleep(30)\n")  # fmt: skip
        with mock.patch.object(rk, "PIPE_DRAIN_S", 0.3):
            b = rk.BgProc([sys.executable, "-c", code], dict(os.environ), self.tmp)
            b.wait_for(lambda t: "Forwarding" in t, "started", timeout=30)
            self.addCleanup(kill_quiet, int(b.stdout().split()[1]))  # the escaped holder of stdout/stderr
            b.stop(signal.SIGKILL)
        self.assertIs(b.capture_complete, False)
        self.assertTrue(rk.bg_capture_errors(b, "port-forward"))
        done = tl.FakeBg("x")
        self.assertTrue(rk.bg_capture_errors(done, "x"), "not stopped yet: no evidence")
        done.stop()
        self.assertEqual(rk.bg_capture_errors(done, "x"), [])

    def test_main_for_resets_inherited_ignored_sigchld(self) -> None:
        """R4 P1-10: under an inherited SIGCHLD=SIG_IGN (the `--bin-dir` entry
        bypasses the Cargo supervisor), `Kubectl.run` through `main_for` still
        reads a child's `exit 7` as 7, never 0."""
        before = signal.getsignal(signal.SIGCHLD)
        self.addCleanup(signal.signal, signal.SIGCHLD, before)
        kbin = tl.write_script(self.tmp / "kubectl7", "import sys\nsys.exit(7)\n")
        seen: list[int] = []

        def run_gate(gate_name, suite_cls, args):  # noqa: ANN001, ANN202
            seen.append(rk.Kubectl(kbin, "1.37", "v1.37.0", self.tmp / "kc", self.tmp).run("version", timeout=10).rc)
            return 0

        signal.signal(signal.SIGCHLD, signal.SIG_IGN)
        with mock.patch.object(rk, "run_gate", run_gate), contextlib.redirect_stdout(io.StringIO()):
            rk.main_for("stub-gate", StubSuite, "d", str(self.tmp / "w"), pathlib.Path("/nonexistent"), ["--bin-dir", str(self.tmp)])
        self.assertEqual(seen, [7])
        self.assertEqual(signal.getsignal(signal.SIGCHLD), signal.SIG_DFL)
        # And a status the kernel reaped behind our back is never read as success.
        signal.signal(signal.SIGCHLD, signal.SIG_IGN)
        p = subprocess.Popen([sys.executable, "-c", "import sys; sys.exit(7)"])
        time.sleep(0.5)
        self.assertEqual(rk.wait_exit_nowait(p, 5), rk.STATUS_LOST)

    def test_pinned_dir_rmtree_errors_are_failures(self) -> None:
        if os.geteuid() == 0:
            self.fail("run the self-test unprivileged: root ignores directory permissions")
        pin = rk.PinnedDir.create(self.tmp, "pin-")
        locked = pin.path / "locked"
        locked.mkdir()
        (locked / "f").write_text("x")
        locked.chmod(0o500)
        self.addCleanup(lambda: locked.exists() and locked.chmod(0o700))
        problem = pin.remove()
        self.assertIsNotNone(problem)
        self.assertIn("still exists", problem or "")

    # -- P1-4: a skipped mandatory test fails --self-test -------------------------

    def test_self_test_fails_on_skips(self) -> None:
        mod = self.tmp / "rk_selftest_probe_skip.py"
        mod.write_text(
            "import unittest\n"
            "class T(unittest.TestCase):\n"
            "    def test_ok(self):\n        pass\n"
            "    @unittest.skipUnless(False, 'openssl CLI needed')\n"
            "    def test_mutations(self):\n        pass\n",
            encoding="utf-8",
        )
        with contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(io.StringIO()):
            rc = rk.self_test(mod)
        self.assertEqual(rc, 1, out.getvalue())
        self.assertIn("skipped (mandatory)", out.getvalue())
        ok = self.tmp / "rk_selftest_probe_ok.py"
        ok.write_text("import unittest\nclass T(unittest.TestCase):\n    def test_ok(self):\n        pass\n", encoding="utf-8")
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(rk.self_test(ok), 0)
        empty = self.tmp / "rk_selftest_probe_empty.py"
        empty.write_text("import unittest\n", encoding="utf-8")
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(rk.self_test(empty), 1)


# ---------------------------------------------------------------------------
# R2 P1-8: every run.sh builds through rk_release_build.py; cancelling the
# build kills Cargo's whole process group and every escaped descendant.
# ---------------------------------------------------------------------------

RUN_SH = {g: REPO / "tools" / g / "run.sh" for g in ("kubectl-logs", "kubectl-exec-attach-cp", "kubectl-port-forward-proxy")}

FAKE_CARGO = r"""#!/bin/sh
d="$RK_FAKE_CARGO_DIR"
printf '%s\n' "$*" > "$d/argv"
pwd > "$d/cwd"
if [ "$RK_FAKE_CARGO" = ok ]; then
  # tools/lib/build_rk.py's JSON protocol; a NON-executable `rustkube`, so the
  # driver handed `--bin-dir <CARGO_TARGET_DIR>/gate` reports missing binaries.
  out="$CARGO_TARGET_DIR/gate"
  mkdir -p "$out" && : > "$out/rustkube"
  printf '{"reason":"compiler-artifact","target":{"kind":["bin"],"name":"rustkube"},"executable":"%s"}\n' "$out/rustkube"
  exit 0
fi
echo $$ > "$d/cargo.tmp" && mv "$d/cargo.tmp" "$d/cargo"
sleep 300 &
echo $! > "$d/member.tmp" && mv "$d/member.tmp" "$d/member"
"$RK_PY" -c 'import os, sys, time
os.setsid()
open(sys.argv[1] + ".tmp", "w").write(str(os.getpid()))
os.rename(sys.argv[1] + ".tmp", sys.argv[1])
time.sleep(300)' "$d/escaped" &
wait
"""


class RunShBuildTests(TmpCase):
    def start(self, script: pathlib.Path, preexec: Any = None, **env_extra: str) -> subprocess.Popen:
        bin_dir = self.tmp / "bin"
        bin_dir.mkdir(exist_ok=True)
        cargo = bin_dir / "cargo"
        cargo.write_text(FAKE_CARGO, encoding="utf-8")
        cargo.chmod(0o755)
        drop = ("RK_APISERVER_HARNESS_BIN", "RK_KUBECTL_GATE_DRIVER", "RK_RELEASE_BIN_DIR", "KUBECTL_SLOTS", "CARGO_TARGET_DIR", "RK_FAKE_CARGO", "RK_BUILD_PROFILE")
        env = {k: v for k, v in os.environ.items() if k not in drop}
        env.update(PATH=f"{bin_dir}:{os.environ.get('PATH', '/usr/bin:/bin')}", RK_FAKE_CARGO_DIR=str(self.tmp), RK_PY=sys.executable, **env_extra)
        out = open(self.tmp / "out.txt", "wb")  # noqa: SIM115 - the child owns it
        self.addCleanup(out.close)
        p = subprocess.Popen(["bash", str(script)], env=env, stdin=subprocess.DEVNULL, stdout=out, stderr=subprocess.STDOUT, start_new_session=True,
                             preexec_fn=preexec)  # fmt: skip
        self.addCleanup(lambda: p.poll() is None and (p.kill(), p.wait()))
        return p

    def pid_file(self, name: str, p: subprocess.Popen, timeout: float = 60.0) -> int:
        f = self.tmp / name
        deadline = time.monotonic() + timeout
        while not f.exists():
            if p.poll() is not None or time.monotonic() > deadline:
                self.fail(f"fake cargo never wrote {name} (rc={p.poll()}): {(self.tmp / 'out.txt').read_text(errors='replace')[-2000:]}")
            time.sleep(0.05)
        pid = int(f.read_text())
        self.addCleanup(kill_quiet, pid)
        return pid

    def cancel(self, gate: str, sig: int, whole_group: bool, preexec: Any = None) -> None:
        p = self.start(RUN_SH[gate], preexec)
        pids = {n: self.pid_file(n, p) for n in ("cargo", "member", "escaped")}
        for n, pid in pids.items():
            info = rk.read_proc(pid)
            self.assertTrue(info is not None and info.state not in ("Z", "X"), f"{n} runs before the cancel")
        if whole_group:
            os.killpg(p.pid, sig)  # Ctrl-C at a terminal: the caller's whole process group
        else:
            os.kill(p.pid, sig)  # the run.sh PID alone (CI cancel)
        rc = p.wait(timeout=60)
        self.assertEqual(rc, 128 + sig, (self.tmp / "out.txt").read_text(errors="replace")[-2000:])
        for n, pid in pids.items():
            assert_gone(self, pid, f"{gate}: {n}", timeout=5)
        self.assertEqual((self.tmp / "argv").read_text().split(), rk_release_build().cargo_argv()[1:])

    def test_sigterm_during_build_kills_all_descendants(self) -> None:
        for gate in RUN_SH:
            with self.subTest(gate=gate):
                for f in ("cargo", "member", "escaped", "argv"):
                    with contextlib.suppress(FileNotFoundError):
                        (self.tmp / f).unlink()
                self.cancel(gate, signal.SIGTERM, whole_group=False)

    def test_sigint_to_process_group_during_build(self) -> None:
        self.cancel("kubectl-exec-attach-cp", signal.SIGINT, whole_group=True)

    # -- R3 P1-8: the supervisor never depends on inherited signal state ----------

    def reset(self) -> None:
        for f in ("cargo", "member", "escaped", "argv", "cwd"):
            with contextlib.suppress(FileNotFoundError):
                (self.tmp / f).unlink()

    def test_inherited_blocked_sigterm_still_cancels_the_build(self) -> None:
        """run.sh started with SIGTERM (and SIGINT / SIGHUP) BLOCKED: the
        supervisor unblocks them, so a cancel still kills the build (143)
        instead of letting Cargo finish."""
        def blocked() -> None:
            signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGTERM, signal.SIGINT, signal.SIGHUP})

        for gate in ("kubectl-logs", "kubectl-port-forward-proxy"):
            with self.subTest(gate=gate):
                self.reset()
                self.cancel(gate, signal.SIGTERM, whole_group=False, preexec=blocked)

    def test_inherited_sigchld_ignored_build_and_cancel(self) -> None:
        """run.sh started with SIGCHLD=SIG_IGN (Cargo would be auto-reaped ->
        ChildProcessError): the supervisor resets it, so a successful build
        hands over and a cancel still exits 143 with every descendant gone."""
        def ignored() -> None:
            signal.signal(signal.SIGCHLD, signal.SIG_IGN)

        target = self.tmp / "tgt"
        p = self.start(RUN_SH["kubectl-logs"], ignored, RK_FAKE_CARGO="ok", CARGO_TARGET_DIR=str(target))
        rc = p.wait(timeout=120)
        out = (self.tmp / "out.txt").read_text(errors="replace")
        self.assertEqual(rc, 2, out[-2000:])
        self.assertNotIn("ChildProcessError", out)
        self.assertIn("missing release binaries", out)
        self.reset()
        self.cancel("kubectl-exec-attach-cp", signal.SIGTERM, whole_group=False, preexec=ignored)

    def test_cargo_starts_with_default_signal_state(self) -> None:
        """Cargo inherits default dispositions and an empty mask, whatever the
        supervisor inherited."""
        cargo = self.tmp / "bin" / "cargo"
        (self.tmp / "bin").mkdir(exist_ok=True)
        cargo.write_text(  # Python never changes the inherited mask / SIGTERM / SIGCHLD dispositions
            f"#!{sys.executable}\nimport os\nst = open('/proc/self/status').read().splitlines()\n"
            "open(os.environ['RK_FAKE_CARGO_DIR'] + '/sigstate', 'w').write('\\n'.join(x for x in st if x.startswith(('SigBlk:', 'SigIgn:'))))\n",
            encoding="utf-8",
        )
        cargo.chmod(0o755)

        def hostile() -> None:
            signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGTERM, signal.SIGINT, signal.SIGHUP, signal.SIGCHLD})
            signal.signal(signal.SIGCHLD, signal.SIG_IGN)
            signal.signal(signal.SIGTERM, signal.SIG_IGN)

        env = {k: v for k, v in os.environ.items() if k not in ("RK_APISERVER_HARNESS_BIN", "RK_KUBECTL_GATE_DRIVER", "RK_RELEASE_BIN_DIR", "KUBECTL_SLOTS", "RK_BUILD_PROFILE")}
        env.update(PATH=f"{self.tmp / 'bin'}:{os.environ.get('PATH', '/usr/bin:/bin')}", RK_FAKE_CARGO_DIR=str(self.tmp), CARGO_TARGET_DIR=str(self.tmp / "tgt"))
        r = subprocess.run(["bash", str(RUN_SH["kubectl-logs"])], env=env, stdin=subprocess.DEVNULL, capture_output=True, timeout=120,
                           preexec_fn=hostile)  # fmt: skip
        # This cargo reports no `rustkube` executable: the build fails closed (1).
        self.assertEqual(r.returncode, 1, r.stderr[-2000:])
        self.assertIn(b"did not report the rustkube bin executable", r.stderr)
        state = dict(line.split(":", 1) for line in (self.tmp / "sigstate").read_text().splitlines())
        blocked, ignored = int(state["SigBlk"].strip(), 16), int(state["SigIgn"].strip(), 16)
        for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP, signal.SIGCHLD):
            self.assertFalse(blocked & (1 << (sig - 1)), f"{sig!r} blocked in Cargo")
        for sig in (signal.SIGTERM, signal.SIGCHLD):
            self.assertFalse(ignored & (1 << (sig - 1)), f"{sig!r} ignored in Cargo")

    def test_successful_build_hands_over_to_the_driver(self) -> None:
        target = self.tmp / "tgt"
        for gate in RUN_SH:
            with self.subTest(gate=gate):
                p = self.start(RUN_SH[gate], RK_FAKE_CARGO="ok", CARGO_TARGET_DIR=str(target))
                rc = p.wait(timeout=120)
                out = (self.tmp / "out.txt").read_text(errors="replace")
                # The driver ran with --bin-dir <CARGO_TARGET_DIR>/gate (no executable -> exit 2).
                self.assertEqual(rc, 2, out[-2000:])
                self.assertIn("missing release binaries", out)
                self.assertIn(str(target / "gate" / "rustkube-server-single"), out)
                self.assertEqual((self.tmp / "cwd").read_text().strip(), str(REPO))
                self.assertEqual((self.tmp / "argv").read_text().split(), rk_release_build().cargo_argv()[1:])
                for alias in ("rustkube-server-single", "rustkube-anchor", "rustkube-rt", "rustkube-launch"):
                    self.assertEqual(os.readlink(target / "gate" / alias), "rustkube")

    def test_build_rk_argv_and_bin_dir(self) -> None:
        rb = rk_release_build()
        base = ["cargo", "build", "--locked", "-p", "rustkube", "--bin", "rustkube"]
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("RK_BUILD_PROFILE", None)
            self.assertEqual(rb.cargo_argv()[:9], [*base, "--profile", "gate"])
            os.environ["RK_BUILD_PROFILE"] = "release"
            self.assertEqual(rb.cargo_argv()[:8], [*base, "--release"])
            os.environ["RK_BUILD_PROFILE"] = "bench"
            with self.assertRaises(rb.build_rk.BuildError):
                rb.cargo_argv()
            with contextlib.redirect_stderr(io.StringIO()) as err:
                self.assertEqual(rb.main(["--gate", "g", "--repo-root", "/r", "--", "d.py"]), 2)
            self.assertIn("RK_BUILD_PROFILE", err.getvalue())
        self.assertNotIn("--bins", rb.cargo_argv())
        msg = '{"reason":"compiler-artifact","target":{"kind":["bin"],"name":"rustkube"},"executable":"%s"}'
        for exe, want in ((self.tmp / "abs" / "gate" / "rustkube", self.tmp / "abs" / "gate"),
                          (pathlib.Path("rel/gate/rustkube"), self.tmp / "rel" / "gate")):
            (self.tmp / want).mkdir(parents=True, exist_ok=True)
            (want / "rustkube").write_text("")
            self.assertEqual(rb.built_bin_dir("noise\n" + msg % exe, str(self.tmp)), str(want))
            self.assertEqual(os.readlink(want / "rustkube-launch"), "rustkube")
        with self.assertRaises(rb.build_rk.BuildError):
            rb.built_bin_dir('{"reason":"build-finished"}', str(self.tmp))
        with self.assertRaises(SystemExit):
            rb.parse(["--gate", "g", "--repo-root", "/r"])
        self.assertEqual(rb.parse(["--gate", "g", "--repo-root", "/r", "--", "d.py", "--x"]), ("g", "/r", "d.py", ["--x"]))


def rk_release_build():  # noqa: ANN201
    return rk.load_module("rk_release_build", HERE / "rk_release_build.py")


if __name__ == "__main__":
    unittest.main()
