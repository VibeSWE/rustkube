#!/usr/bin/env python3
"""Unit tests of the `test-kubectl-debug` gate (no server, no kubectl): the
pure validators, the BusyBox-safe target command, the PTY attach driver,
the verified teardown and the SIGTERM path (harmless stand-in children).
They use `self.assert*` only, so they also pass (and still check
everything) under `-O` / `-OO`:

    python3 -m unittest -v tools/kubectl-debug/test_unit.py
    python3 -OO -m unittest -v tools/kubectl-debug/test_unit.py
"""

from __future__ import annotations

import copy
import importlib.util
import json
import os
import pathlib
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from typing import Any

HERE = pathlib.Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location("kdebug_gate", HERE / "test_kubectl_debug.py")
gate = importlib.util.module_from_spec(_spec)  # type: ignore[arg-type]
_spec.loader.exec_module(gate)  # type: ignore[union-attr]

NS = "kdebug-1-37"
HOST_ROOT = {"name": "host-root", "hostPath": {"path": "/"}}


def source_pod() -> dict:
    return {
        "metadata": {"name": "target", "namespace": NS, "uid": "u-src", "labels": {"app": "x"}},
        "spec": {"containers": [{"name": "app", "image": gate.DEBUG_IMAGE, "readinessProbe": {"exec": {"command": ["true"]}}}]},
    }


def copied_pod(image: str = gate.COPY_IMAGE) -> dict:
    return {
        "metadata": {"name": "target-copy", "namespace": NS, "uid": "u-copy"},
        "spec": {"shareProcessNamespace": True, "containers": [{"name": "app", "image": image}]},
    }


def node_pod() -> dict:
    return {
        "metadata": {"name": "node-debugger-rk-debug-node-abcde", "namespace": NS},
        "spec": {
            "nodeName": gate.NODE_NAME, "hostIPC": True, "hostNetwork": True, "hostPID": True,
            "restartPolicy": "Never", "tolerations": [{"operator": "Exists"}], "volumes": [HOST_ROOT],
            "containers": [{"name": "debugger", "image": gate.DEBUG_IMAGE, "volumeMounts": [{"name": "host-root", "mountPath": "/host"}]}],
        },
    }  # fmt: skip


def ephemeral_pod(**over: object) -> dict:
    ec = {
        "name": "debugger", "image": gate.DEBUG_IMAGE, "targetContainerName": "app",
        "terminationMessagePolicy": "File", "securityContext": {"capabilities": {"add": ["SYS_PTRACE"]}},
    }  # fmt: skip
    ec.update(over)
    pod = source_pod()
    pod["spec"]["ephemeralContainers"] = [ec]
    return pod


class Slots(unittest.TestCase):
    def test_parse(self) -> None:
        self.assertEqual(gate.parse_slots("1.36, 1.37,1.38"), ["1.36", "1.37", "1.38"])
        for bad in ("", " , ", "1.37,1.37", "v1.37", "1.37.3", "latest"):
            with self.assertRaises(gate.VerificationError, msg=bad):
                gate.parse_slots(bad)

    def test_namespace_is_dns_label(self) -> None:
        self.assertEqual(gate.slot_namespace("1.37"), "kdebug-1-37")

    def test_default_slots_are_pinned(self) -> None:
        pins = gate.json.loads((gate.SKEW_DIR / "versions.json").read_text())["kubectl"]
        for slot in gate.DEFAULT_SLOTS:
            self.assertIn(slot, pins)
        self.assertEqual(pins["1.37"]["version"], "v1.37.3")


class Discovery(unittest.TestCase):
    def entry(self, **over: object) -> dict:
        e = {"name": "pods/ephemeralcontainers", "kind": "Pod", "namespaced": True, "verbs": ["get", "patch", "update"]}
        e.update(over)
        return {"resources": [{"name": "pods"}, e]}

    def test_upstream_shape_ok(self) -> None:
        self.assertEqual(gate.discovery_problems(self.entry()), [])
        self.assertEqual(gate.discovery_problems(self.entry(verbs=["update", "get", "patch"])), [])

    def test_missing_or_wrong(self) -> None:
        self.assertTrue(gate.discovery_problems({"resources": [{"name": "pods"}]}))
        self.assertTrue(gate.discovery_problems(self.entry(kind="EphemeralContainers")))
        self.assertTrue(gate.discovery_problems(self.entry(verbs=["get", "patch", "update", "create"])))
        self.assertTrue(gate.discovery_problems(self.entry(namespaced=False)))


class RequestLog(unittest.TestCase):
    URL = f"https://127.0.0.1:6443/api/v1/namespaces/{NS}/pods/target/ephemeralcontainers"

    def test_structured_and_plain_forms(self) -> None:
        structured = f'I1205 12:00:00.1 1 round_trippers.go:632] "Response" verb="PATCH" url="{self.URL}" status="200 OK" milliseconds=4'
        plain = f"I1205 12:00:00.1 1 round_trippers.go:553] PATCH {self.URL} 200 OK in 4 milliseconds"
        for line in (structured, plain):
            self.assertEqual(gate.request_log(line), [("PATCH", self.URL, 200)])
            self.assertEqual(gate.ephemeral_patch_problems(line, NS, "target"), [])

    def test_wrong_path_status_or_missing(self) -> None:
        main = f'verb="PATCH" url="https://h/api/v1/namespaces/{NS}/pods/target" status="200 OK"'
        self.assertTrue(gate.ephemeral_patch_problems(main, NS, "target"))
        notfound = f'verb="PATCH" url="{self.URL}" status="404 Not Found"'
        self.assertTrue(gate.ephemeral_patch_problems(notfound, NS, "target"))
        self.assertTrue(gate.ephemeral_patch_problems("", NS, "target"))
        other_pod = f'verb="PATCH" url="{self.URL.replace("/target/", "/other/")}" status="200 OK"'
        self.assertTrue(gate.ephemeral_patch_problems(other_pod, NS, "target"))

    def test_urlpath_strips_query(self) -> None:
        self.assertEqual(gate.urlpath("https://h:1/api/v1/x?fieldManager=kubectl-debug"), "/api/v1/x")


class Ephemeral(unittest.TestCase):
    def test_ok(self) -> None:
        self.assertEqual(gate.ephemeral_problems(ephemeral_pod(), "debugger", "app", gate.DEBUG_IMAGE), [])

    def test_each_defect(self) -> None:
        cases = {
            "missing": source_pod(),
            "target": ephemeral_pod(targetContainerName=""),
            "image": ephemeral_pod(image="busybox"),
            "ptrace": ephemeral_pod(securityContext=None),
            "defaults": ephemeral_pod(terminationMessagePolicy=""),
        }
        for what, pod in cases.items():
            self.assertTrue(gate.ephemeral_problems(pod, "debugger", "app", gate.DEBUG_IMAGE), what)


class CopyTo(unittest.TestCase):
    def test_set_image_ok(self) -> None:
        self.assertEqual(gate.copy_problems(copied_pod(), source_pod(), gate.COPY_IMAGE, None), [])

    def test_debug_container_ok(self) -> None:
        pod = copied_pod(gate.DEBUG_IMAGE)
        pod["spec"]["containers"].append({"name": "dbg", "image": gate.DEBUG_IMAGE})
        self.assertEqual(gate.copy_problems(pod, source_pod(), None, "dbg"), [])
        self.assertTrue(gate.copy_problems(copied_pod(), source_pod(), None, "dbg"))
        # The general profile (applied with a debug container) drops probes.
        pod["spec"]["containers"][0]["readinessProbe"] = {"exec": {}}
        self.assertTrue(gate.copy_problems(pod, source_pod(), None, "dbg"))

    def test_set_image_only_keeps_probes(self) -> None:
        pod = copied_pod()
        pod["spec"]["containers"][0]["readinessProbe"] = {"exec": {}}
        self.assertEqual(gate.copy_problems(pod, source_pod(), gate.COPY_IMAGE, None), [])

    def test_each_defect(self) -> None:
        def mutate(f) -> dict:
            pod = copied_pod()
            f(pod)
            return pod

        cases = {
            "no shared pid": mutate(lambda p: p["spec"].pop("shareProcessNamespace")),
            "old image": copied_pod(gate.DEBUG_IMAGE),
            "kept ephemeral": mutate(lambda p: p["spec"].update(ephemeralContainers=[{"name": "d"}])),
            "lost container": mutate(lambda p: p["spec"]["containers"][0].update(name="other")),
            "same uid": mutate(lambda p: p["metadata"].update(uid="u-src")),
        }
        for what, pod in cases.items():
            self.assertTrue(gate.copy_problems(pod, source_pod(), gate.COPY_IMAGE, None), what)


class NodeDebugger(unittest.TestCase):
    def test_ok(self) -> None:
        self.assertEqual(gate.node_debugger_problems(node_pod(), gate.NODE_NAME, gate.DEBUG_IMAGE), [])

    def test_each_defect(self) -> None:
        mutations = {
            "nodeName": lambda s: s.update(nodeName="other"),
            "hostIPC": lambda s: s.pop("hostIPC"),
            "hostNetwork": lambda s: s.update(hostNetwork=False),
            "hostPID": lambda s: s.pop("hostPID"),
            "restartPolicy": lambda s: s.update(restartPolicy="Always"),
            "tolerations": lambda s: s.update(tolerations=[{"operator": "Exists", "key": "k"}]),
            "no host root": lambda s: s.update(volumes=[{"name": "host-root", "hostPath": {"path": "/var"}}]),
            "not at /host": lambda s: s["containers"][0].update(volumeMounts=[{"name": "host-root", "mountPath": "/mnt"}]),
            "image": lambda s: s["containers"][0].update(image="busybox"),
            "two containers": lambda s: s["containers"].append({"name": "x"}),
        }
        for what, f in mutations.items():
            pod = copy.deepcopy(node_pod())
            f(pod["spec"])
            self.assertTrue(gate.node_debugger_problems(pod, gate.NODE_NAME, gate.DEBUG_IMAGE), what)

    def test_parse_kubectl_output(self) -> None:
        out = "Creating debugging pod node-debugger-rk-debug-node-x7k2p with container debugger on node rk-debug-node.\n"
        self.assertEqual(gate.parse_node_debug_output(out), ("node-debugger-rk-debug-node-x7k2p", "debugger", "rk-debug-node"))
        with self.assertRaises(gate.VerificationError):
            gate.parse_node_debug_output("error: nodes \"x\" not found")


class Statuses(unittest.TestCase):
    POD = {
        "status": {
            "containerStatuses": [{"name": "app", "state": {"running": {}}, "containerID": "rustkube://k1-0"}],
            "ephemeralContainerStatuses": [{"name": "debugger", "state": {"waiting": {}}, "containerID": ""}],
        }
    }

    def test_running(self) -> None:
        self.assertTrue(gate.status_running(self.POD, "app"))
        self.assertFalse(gate.status_running(self.POD, "debugger", ephemeral=True))
        self.assertFalse(gate.status_running(self.POD, "missing"))

    def test_container_id(self) -> None:
        self.assertEqual(gate.container_id(self.POD, "app"), "k1-0")
        self.assertIsNone(gate.container_id(self.POD, "debugger", ephemeral=True))
        self.assertIsNone(gate.container_id({"status": {"containerStatuses": [{"name": "a", "containerID": "containerd://x"}]}}, "a"))

    def test_cgroup_leaf(self) -> None:
        text = "0::/rk-kdebug-1/pod-1234-abcd/ctr-k1-0\n"
        self.assertEqual(gate.cgroup_pod_ctr(text), ("1234-abcd", "k1-0"))
        self.assertIsNone(gate.cgroup_pod_ctr("0::/user.slice/session-1.scope\n"))
        self.assertIsNone(gate.cgroup_pod_ctr("1:name=systemd:/pod-x/ctr-y\n"))

    def test_namespace_problems(self) -> None:
        want = {"pid": "pid:[1]", "net": "net:[2]"}
        self.assertEqual(gate.namespace_problems("x", {"pid": "pid:[1]", "net": "net:[2]", "ipc": "ipc:[3]"}, want), [])
        self.assertEqual(len(gate.namespace_problems("x", {"pid": "pid:[9]"}, want)), 2)


ALL = list(gate.REQUIRED_SLOTS)


class Verdicts(unittest.TestCase):
    def test_fake_runtime_never_claims_pass(self) -> None:
        self.assertEqual(gate.verdict("fake-runtime", [], ALL), gate.VERDICT_API_PASS)
        self.assertEqual(gate.verdict("node-local", [], ALL), gate.VERDICT_PASS)
        self.assertEqual(gate.verdict("node-local", ["x"], ALL), gate.VERDICT_FAIL)
        self.assertEqual(gate.verdict("fake-runtime", ["x"], ALL), gate.VERDICT_FAIL)
        self.assertFalse(gate.counts_for_gate(gate.VERDICT_API_PASS))

    def test_single_slot_node_local_is_never_pass(self) -> None:
        """Astra R1 P1-6: `--node-local --kubectl 1.37` is PARTIAL-PASS."""
        self.assertEqual(gate.REQUIRED_SLOTS, ("1.36", "1.37", "1.38"))
        for slots in (["1.37"], ["1.36", "1.38"], ["1.36", "1.37"], [], ["1.35", "1.37", "1.38"]):
            v = gate.verdict("node-local", [], slots)
            self.assertEqual(v, gate.VERDICT_PARTIAL_PASS, slots)
            self.assertNotEqual(v, gate.VERDICT_PASS, slots)
            self.assertFalse(gate.counts_for_gate(v), slots)
        self.assertEqual(gate.verdict("node-local", [], ["1.38", "1.36", "1.37", "1.35"]), gate.VERDICT_PASS)
        self.assertTrue(gate.counts_for_gate(gate.VERDICT_PASS))
        self.assertEqual(gate.verdict("node-local", ["x"], ["1.37"]), gate.VERDICT_FAIL)
        # The slots a run requested are not the slots it completed.
        self.assertEqual(gate.parse_args(["--node-local", "--kubectl", "1.37"]).kubectl, "1.37")

    def test_check_survives_optimize(self) -> None:
        with self.assertRaises(gate.VerificationError):
            gate.check(False, "boom")
        code = (
            "import importlib.util,sys;"
            f"s=importlib.util.spec_from_file_location('g',{str(HERE / 'test_kubectl_debug.py')!r});"
            "m=importlib.util.module_from_spec(s);s.loader.exec_module(m);"
            "\ntry:\n m.check(False,'x')\nexcept m.VerificationError:\n sys.exit(0)\nsys.exit(3)"
        )
        r = subprocess.run([sys.executable, "-O", "-c", code], capture_output=True, text=True, timeout=30)
        self.assertEqual(r.returncode, 0, r.stderr)


class Args(unittest.TestCase):
    def test_modes_exclusive_and_default(self) -> None:
        a = gate.parse_args([])
        self.assertFalse(a.node_local)
        self.assertTrue(a.bin_dir.endswith("target/release"))
        self.assertTrue(gate.parse_args(["--node-local"]).node_local)
        with self.assertRaises(SystemExit):
            gate.parse_args(["--node-local", "--fake-runtime"])
        with self.assertRaises(gate.VerificationError):
            gate.parse_args(["--pod-timeout", "0"])

    def test_target_pod_manifest(self) -> None:
        pod = gate.target_pod(NS)
        self.assertEqual(pod["metadata"]["namespace"], NS)
        c = pod["spec"]["containers"][0]
        self.assertEqual(c["name"], gate.TARGET_CONTAINER)
        self.assertEqual(c["command"], gate.target_command())
        self.assertIn(gate.TARGET_MARKER, c["command"])
        self.assertIn("readinessProbe", c)  # the copy must drop it

    def test_help_without_docstrings(self) -> None:
        """`-OO` strips `__doc__`; `--help` must still work."""
        for flags in ([], ["-O"], ["-OO"]):
            r = subprocess.run(
                [sys.executable, *flags, str(HERE / "test_kubectl_debug.py"), "--help"],
                capture_output=True, text=True, timeout=30,
            )  # fmt: skip
            self.assertEqual(r.returncode, 0, f"{flags}: {r.stderr}")
            self.assertIn("test-gate test-kubectl-debug", " ".join(r.stdout.split()))
            self.assertIn("--node-local", r.stdout)

    def test_images_digest_pinned(self) -> None:
        for image in (gate.DEBUG_IMAGE, gate.COPY_IMAGE):
            repo, digest = image.split("@sha256:")
            self.assertTrue(repo.startswith("registry.k8s.io/e2e-test-images/busybox:"))
            self.assertRegex(digest, r"^[0-9a-f]{64}$")
        self.assertNotEqual(gate.DEBUG_IMAGE, gate.COPY_IMAGE)


# A BusyBox stand-in: one binary dispatching applets by basename(argv[0]),
# exactly like BusyBox (`sh` hands over to the system shell, whose `sleep`
# then resolves back to this binary through PATH).
MULTICALL_C = r"""
#include <libgen.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
int main(int argc, char **argv) {
    const char *applet = basename(argv[0]);
    if (strcmp(applet, "sleep") == 0) {
        if (argc != 2) return 1;
        sleep((unsigned)atoi(argv[1]));
        return 0;
    }
    if (strcmp(applet, "sh") == 0) { execv("/bin/sh", argv); return 126; }
    fprintf(stderr, "%s: applet not found\n", applet);
    return 127;
}
"""


def cmdline(pid: int) -> list[str]:
    raw = pathlib.Path(f"/proc/{pid}/cmdline").read_bytes()
    return [a.decode() for a in raw.split(b"\0") if a]


class TargetCommand(unittest.TestCase):
    """Astra R1 P1-4: the target process must survive BusyBox's argv[0]
    applet dispatch and carry the marker in `/proc/<pid>/cmdline`."""

    bindir: pathlib.Path | None = None

    @classmethod
    def setUpClass(cls) -> None:
        cls.tmp = tempfile.TemporaryDirectory(prefix="kdebug-unit-")
        tmp = pathlib.Path(cls.tmp.name)
        busybox = shutil.which("busybox")
        cc = shutil.which("cc") or shutil.which("gcc") or shutil.which("clang")
        multicall = tmp / "multicall"
        if busybox:
            multicall = pathlib.Path(busybox)
        elif cc:
            (tmp / "multicall.c").write_text(MULTICALL_C, encoding="utf-8")
            r = subprocess.run([cc, "-O1", "-o", str(multicall), str(tmp / "multicall.c")], capture_output=True, text=True, timeout=60)
            if r.returncode != 0:
                return
        else:
            return
        cls.bindir = tmp / "bin"
        cls.bindir.mkdir()
        for applet in ("sh", "sleep"):
            (cls.bindir / applet).symlink_to(multicall)

    @classmethod
    def tearDownClass(cls) -> None:
        cls.tmp.cleanup()

    def test_shape(self) -> None:
        argv = gate.target_command()
        self.assertEqual(argv[:2], ["sh", "-c"])
        self.assertEqual(argv[3], gate.TARGET_MARKER)  # `$0` of the long-lived sh
        self.assertNotIn("exec", argv[2])  # neither `exec -a` nor exec'ing sleep away
        self.assertRegex(argv[2], r"^sleep \d+; exit 0$")

    def run_under(self, argv: list[str], env: dict[str, str] | None) -> None:
        # Exits cleanly with `sleep 0`.
        r = subprocess.run(argv[:2] + [argv[2].replace(f"sleep {gate.TARGET_SLEEP_S}", "sleep 0")] + argv[3:],
                           env=env, capture_output=True, text=True, timeout=30)  # fmt: skip
        self.assertEqual(r.returncode, 0, r.stderr)
        # Stays alive, the marker in its cmdline.
        p = subprocess.Popen(argv[:2] + [argv[2].replace(f"sleep {gate.TARGET_SLEEP_S}", "sleep 30")] + argv[3:], env=env)
        try:
            time.sleep(0.5)
            self.assertIsNone(p.poll(), "target process exited")
            self.assertIn(gate.TARGET_MARKER, cmdline(p.pid))
        finally:
            p.kill()
            p.wait()

    def test_runs_under_system_sh(self) -> None:
        self.run_under(gate.target_command(), None)

    def test_runs_under_busybox_dispatch(self) -> None:
        if self.bindir is None:
            self.skipTest("neither busybox nor a C compiler for the multicall stand-in")
        env = {"PATH": str(self.bindir)}
        # The stand-in reproduces the R1 bug: argv[0] = marker is no applet.
        old = ["sh", "-c", f"exec -a {gate.TARGET_MARKER} sleep 0"]
        r = subprocess.run(old, env=env, capture_output=True, text=True, timeout=30)
        self.assertNotEqual(r.returncode, 0, "stand-in does not dispatch by argv[0]")
        self.run_under(gate.target_command(), env)


class Attach(unittest.TestCase):
    """Astra R1 P1-5: the attach check needs a TTY and a fresh nonce echo."""

    NONCE = "0123456789abcdef0123456789abcdef"

    def test_kubectl_args(self) -> None:
        args = gate.attach_debug_args(NS, "interactive")
        self.assertIn("-it", args)
        self.assertIn(f"--target={gate.TARGET_CONTAINER}", args)
        self.assertNotIn("--quiet", args)
        self.assertFalse(any(a.startswith("--attach") for a in args))
        self.assertEqual(args[-3:], ["sh", "-c", gate.ATTACH_SCRIPT])

    def test_echo_over_tty_passes(self) -> None:
        out = f"x\r\n PID ARGS\r\n 1 sh -c sleep 100000; exit 0 {gate.TARGET_MARKER}\r\n{gate.ATTACH_PREFIX}{self.NONCE}:tty\r\n"
        self.assertEqual(gate.attach_problems(out, self.NONCE), [])

    def test_log_only_output_fails(self) -> None:
        static = f"PID ARGS\n1 sh -c sleep 100000; exit 0 {gate.TARGET_MARKER}\nRK_KDEBUG_DONE\n"
        self.assertTrue(gate.attach_problems(static, self.NONCE))
        # The local terminal echo of the typed nonce is not the debugger's echo.
        self.assertTrue(gate.attach_problems(static + self.NONCE + "\r\n", self.NONCE))
        # A stale (other) nonce, a missing TTY, the log fallback, no target.
        other = static + f"{gate.ATTACH_PREFIX}{'f' * 32}:tty\n"
        self.assertTrue(gate.attach_problems(other, self.NONCE))
        notty = static + f"{gate.ATTACH_PREFIX}{self.NONCE}:notty\n"
        self.assertTrue(any("TTY" in p for p in gate.attach_problems(notty, self.NONCE)))
        fallback = (
            f"warning: couldn't attach to pod/target, {gate.ATTACH_FALLBACK_TEXT}: x\n"
            f"{gate.ATTACH_PREFIX}{self.NONCE}:tty {gate.TARGET_MARKER}\n"
        )
        self.assertTrue(gate.attach_problems(fallback, self.NONCE))
        self.assertTrue(gate.attach_problems(f"{gate.ATTACH_PREFIX}{self.NONCE}:tty\n", self.NONCE))
        self.assertTrue(gate.attach_problems(f"{gate.ATTACH_PREFIX}static:tty {gate.TARGET_MARKER}", "static"))

    def test_script_without_tty_reports_notty(self) -> None:
        r = subprocess.run(
            ["sh", "-c", gate.ATTACH_SCRIPT], input=f"{self.NONCE}\n{gate.ATTACH_QUIT}\n",
            capture_output=True, text=True, timeout=30,
        )  # fmt: skip
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn(f"{gate.ATTACH_PREFIX}{self.NONCE}:notty", r.stdout)
        self.assertTrue(gate.attach_problems(r.stdout, self.NONCE))

    def test_pty_session_end_to_end(self) -> None:
        """The real driver over `pty.openpty()` against the debugger script,
        with a marked target process in the same PID namespace."""
        target = subprocess.Popen(gate.target_command(30))
        shim = tempfile.TemporaryDirectory(prefix="kdebug-ps-")
        try:
            # BusyBox `ps` lists every process; procps `ps` only this TTY's.
            real_ps = shutil.which("ps")
            if real_ps is None:
                self.skipTest("no ps")
            ps = pathlib.Path(shim.name) / "ps"
            ps.write_text(f'#!/bin/sh\nexec {real_ps} -e "$@"\n', encoding="utf-8")
            ps.chmod(0o755)
            env = dict(os.environ, TERM="xterm", PATH=f"{shim.name}:{os.environ.get('PATH', '/usr/bin:/bin')}")
            nonce = gate.secrets.token_hex(16)
            session = gate.PtySession(["sh", "-c", gate.ATTACH_SCRIPT], env)
            try:
                echoed = gate.drive_attach(session, nonce, 15.0)
            finally:
                rc = session.close(15.0)
            out = session.text()
            self.assertTrue(echoed, out)
            self.assertEqual((rc, session.killed), (0, False), out)
            self.assertEqual(gate.attach_problems(out, nonce), [], out)
        finally:
            target.kill()
            target.wait()
            shim.cleanup()

    def test_pty_session_kills_a_hung_process(self) -> None:
        session = gate.PtySession([sys.executable, "-c", "import time; time.sleep(60)"])
        self.assertFalse(gate.drive_attach(session, "ab" * 16, 1.0))
        rc = session.close(0.5)
        self.assertTrue(session.killed)
        self.assertNotEqual(rc, 0)


SLEEPER = "import time; time.sleep(60)"
GRACEFUL = "import signal, sys, time; signal.signal(signal.SIGTERM, lambda *a: sys.exit({rc})); time.sleep(60)"
STUBBORN = "import signal, time; signal.signal(signal.SIGTERM, signal.SIG_IGN); time.sleep(60)"


def stand_in_server(code: str, tmp: pathlib.Path) -> Any:
    srv = gate.Server(gate.argparse.Namespace(bin_dir=str(tmp)), tmp)
    srv.proc = subprocess.Popen([sys.executable, "-c", code], start_new_session=True)
    time.sleep(0.3)  # let the handler install
    return srv


class Teardown(unittest.TestCase):
    """Astra R1 P1-7: every teardown failure is a failure (→ FAIL)."""

    def setUp(self) -> None:
        self.tmp_obj = tempfile.TemporaryDirectory(prefix="kdebug-teardown-")
        self.tmp = pathlib.Path(self.tmp_obj.name)

    def tearDown(self) -> None:
        self.tmp_obj.cleanup()

    def test_clean_sigterm_exit(self) -> None:
        srv = stand_in_server(GRACEFUL.format(rc=0), self.tmp)
        self.assertEqual(srv.stop(), [])
        self.assertEqual(srv.info["exit"], {"how": "sigterm", "rc": 0})

    def test_nonzero_shutdown_status(self) -> None:
        srv = stand_in_server(GRACEFUL.format(rc=3), self.tmp)
        failures = srv.stop()
        self.assertTrue(any("status 3" in f for f in failures), failures)
        srv = stand_in_server(SLEEPER, self.tmp)  # killed by SIGTERM: -15
        self.assertTrue(srv.stop())

    def test_forced_kill(self) -> None:
        srv = stand_in_server(STUBBORN, self.tmp)
        srv.stop_timeout = 0.5
        failures = srv.stop()
        self.assertTrue(any("SIGKILL" in f for f in failures), failures)
        self.assertEqual(srv.info["exit"]["how"], "sigkill")

    def test_early_exit(self) -> None:
        srv = gate.Server(gate.argparse.Namespace(bin_dir=str(self.tmp)), self.tmp)
        srv.proc = subprocess.Popen([sys.executable, "-c", "pass"])
        srv.proc.wait()
        failures = srv.stop()
        self.assertTrue(any("before teardown" in f for f in failures), failures)

    def test_cleanup_step_failures(self) -> None:
        srv = gate.Server(gate.argparse.Namespace(bin_dir=str(self.tmp)), self.tmp)

        def boom() -> list[str]:
            raise OSError("EBUSY")

        srv.cleanup += [lambda: ["cgroup x not removed"], boom, lambda: []]
        failures = srv.stop()
        self.assertEqual(len(failures), 2, failures)
        cg = self.tmp / "cg"
        (cg / "pod-1" / "ctr-1").mkdir(parents=True)
        self.assertEqual(gate.remove_cgroup_tree(cg), [])
        self.assertFalse(cg.exists())

    def test_mounts_under(self) -> None:
        text = (
            "proc /proc proc rw 0 0\n"
            "tmpfs /run/rk\\040x/data/pods/v tmpfs rw 0 0\n"
            "tmpfs /run/rk-other tmpfs rw 0 0\n"
            "tmpfs /run/rk tmpfs rw 0 0\n"
        )
        self.assertEqual(gate.mounts_under("/run/rk x", text), ["/run/rk x/data/pods/v"])
        self.assertEqual(gate.mounts_under("/run/rk/", text), ["/run/rk"])
        self.assertEqual(gate.mounts_under("/srv", text), [])

    def test_surviving_mount_refuses_removal(self) -> None:
        run_dir = self.tmp / "rk-kdebug-x"
        (run_dir / "data").mkdir(parents=True)
        real = os.path.realpath(run_dir)
        mounts = f"tmpfs {real}/data tmpfs rw 0 0\n"
        removed: list[str] = []
        failures = gate.remove_dir_verified(run_dir, "run dir", read_mounts=lambda: mounts, rmtree=removed.append)
        self.assertTrue(any("mounts survive" in f for f in failures), failures)
        self.assertEqual(removed, [])  # rmtree never called
        self.assertTrue(run_dir.exists())

    def test_realpath_is_checked(self) -> None:
        real_dir = self.tmp / "real"
        (real_dir / "data").mkdir(parents=True)
        link = self.tmp / "link"
        link.symlink_to(real_dir)
        mounts = f"tmpfs {os.path.realpath(real_dir)}/data tmpfs rw 0 0\n"
        failures = gate.remove_dir_verified(link, "run dir", read_mounts=lambda: mounts)
        self.assertTrue(failures)
        self.assertTrue(real_dir.exists())

    def test_unremoved_run_dir(self) -> None:
        run_dir = self.tmp / "rk-kdebug-y"
        run_dir.mkdir()
        failures = gate.remove_dir_verified(run_dir, "run dir", read_mounts=lambda: "", rmtree=lambda p: None)
        self.assertTrue(any("still exists" in f for f in failures), failures)

        def denied(p: str) -> None:
            raise PermissionError(13, "denied", p)

        failures = gate.remove_dir_verified(run_dir, "run dir", read_mounts=lambda: "", rmtree=denied)
        self.assertTrue(any("failed" in f for f in failures) and any("still exists" in f for f in failures), failures)
        self.assertEqual(gate.remove_dir_verified(run_dir, "run dir", read_mounts=lambda: ""), [])
        self.assertFalse(run_dir.exists())

    def test_teardown_failure_fails_the_verdict(self) -> None:
        for code in (GRACEFUL.format(rc=0), GRACEFUL.format(rc=1)):
            run_dir = self.tmp / f"run-{len(code)}-{code[-1]}"
            run_dir.mkdir(exist_ok=True)
            srv = stand_in_server(code, self.tmp)
            failures: list[str] = []
            out = gate.teardown(srv, run_dir, False, failures)
            v = gate.verdict("node-local", failures, ALL)
            if "exit(1)" in code:
                self.assertEqual(v, gate.VERDICT_FAIL, failures)
                self.assertFalse(out["run_dir_removed"])
                self.assertTrue(run_dir.exists())
            else:
                self.assertEqual((v, failures), (gate.VERDICT_PASS, []))
                self.assertTrue(out["run_dir_removed"])
                self.assertFalse(run_dir.exists())


SIGNAL_HARNESS = r"""
import importlib.util, pathlib, subprocess, sys, time
spec = importlib.util.spec_from_file_location("g", sys.argv[1])
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
state = pathlib.Path(sys.argv[2])

def start(self):
    self.proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"], start_new_session=True)
    (state / "child.pid").write_text(str(self.proc.pid))

def wait_ready(self, k):
    (state / "ready").write_text("1")
    time.sleep(60)

m.Server.start = start
m.Gate.wait_ready = wait_ready
m.resolve_kubectl = lambda slot: (pathlib.Path(sys.executable), "v0.0.0")
sys.exit(m.main(["--kubectl", "1.37", "--work-dir", str(state)]))
"""


class Signals(unittest.TestCase):
    """Astra R1 P1-8: SIGTERM to the harness runs the verified teardown."""

    def test_sigterm_tears_down_the_child(self) -> None:
        with tempfile.TemporaryDirectory(prefix="kdebug-sig-") as tmp:
            state = pathlib.Path(tmp)
            h = subprocess.Popen(
                [sys.executable, "-c", SIGNAL_HARNESS, str(HERE / "test_kubectl_debug.py"), str(state)],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            )  # fmt: skip
            try:
                deadline = time.monotonic() + 30
                while not (state / "ready").exists():
                    if h.poll() is not None:
                        self.fail(f"harness exited early ({h.returncode}): {h.communicate()[1]}")
                    self.assertLess(time.monotonic(), deadline, "harness never got ready")
                    time.sleep(0.05)
                child = int((state / "child.pid").read_text())
                self.assertTrue(pathlib.Path(f"/proc/{child}").exists())
                h.send_signal(signal.SIGTERM)
                out, err = h.communicate(timeout=30)
            finally:
                if h.poll() is None:
                    h.kill()
                    h.communicate()
            self.assertEqual(h.returncode, 128 + signal.SIGTERM, err)
            self.assertFalse(pathlib.Path(f"/proc/{child}").exists(), "server stand-in survived the harness")
            report = json.loads(out)
            self.assertEqual(report["interrupted"], signal.SIGTERM)
            self.assertEqual(report["verdict"], gate.VERDICT_FAIL)
            self.assertFalse(report["counts_for_gate"])
            self.assertEqual(report["server"]["exit"]["how"], "sigterm")
            self.assertTrue(any("interrupted by SIGTERM" in f for f in report["failures"]), report["failures"])

    def test_handlers_restore(self) -> None:
        before = signal.getsignal(signal.SIGTERM)
        restore = gate.install_signal_handlers()
        try:
            with self.assertRaises(gate.HarnessInterrupted):
                os.kill(os.getpid(), signal.SIGTERM)
                time.sleep(5)
            # Later signals are ignored (the teardown must not be cut short).
            self.assertEqual(signal.getsignal(signal.SIGTERM), signal.SIG_IGN)
        finally:
            restore()
        self.assertEqual(signal.getsignal(signal.SIGTERM), before)


if __name__ == "__main__":
    unittest.main()
