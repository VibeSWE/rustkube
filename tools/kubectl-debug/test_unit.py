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
RUN_NONCE = "0123abcd4567"
MARKER = gate.target_marker(NS, RUN_NONCE)
HOST_PIDNS = "pid:[4026531836]"
TARGET_PIDNS = "pid:[4026532501]"
OTHER_PIDNS = "pid:[4026532777]"  # e.g. the copy's / another slot's container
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
        pod = gate.target_pod(NS, MARKER)
        self.assertEqual(pod["metadata"]["namespace"], NS)
        c = pod["spec"]["containers"][0]
        self.assertEqual(c["name"], gate.TARGET_CONTAINER)
        self.assertEqual(c["command"], gate.target_command(MARKER))
        self.assertIn(MARKER, c["command"])
        self.assertIn("readinessProbe", c)  # the copy must drop it

    def test_target_marker_unique_per_slot_and_run(self) -> None:
        """Astra R2 #8: a fixed marker was shared by every slot's target pod."""
        marks = [gate.target_marker(gate.slot_namespace(s), n) for s in gate.REQUIRED_SLOTS for n in ("aa" * 6, "bb" * 6)]
        self.assertEqual(len(set(marks)), len(marks))
        for a in marks:
            self.assertTrue(a.startswith(gate.TARGET_MARKER_PREFIX + "-"))
            for b in marks:
                if a != b:
                    self.assertNotIn(a, b)
        args = gate.argparse.Namespace(node_local=False)
        g1, g2 = gate.Gate(args, None, pathlib.Path(".")), gate.Gate(args, None, pathlib.Path("."))  # type: ignore[arg-type]
        self.assertNotEqual(g1.run_nonce, g2.run_nonce)
        for bad in ((NS, ""), (NS, "XYZ12345"), ("Bad_NS", RUN_NONCE)):
            with self.assertRaises(gate.VerificationError, msg=bad):
                gate.target_marker(*bad)
        for bad in (gate.TARGET_MARKER_PREFIX, "other-marker", MARKER + " x"):
            with self.assertRaises(gate.VerificationError, msg=bad):
                gate.target_command(bad)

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
        argv = gate.target_command(MARKER)
        self.assertEqual(argv[:2], ["sh", "-c"])
        self.assertEqual(argv[3], MARKER)  # `$0` of the long-lived sh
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
            self.assertIn(MARKER, cmdline(p.pid))
        finally:
            p.kill()
            p.wait()

    def test_runs_under_system_sh(self) -> None:
        self.run_under(gate.target_command(MARKER), None)

    def test_runs_under_busybox_dispatch(self) -> None:
        if self.bindir is None:
            self.skipTest("neither busybox nor a C compiler for the multicall stand-in")
        env = {"PATH": str(self.bindir)}
        # The stand-in reproduces the R1 bug: argv[0] = marker is no applet.
        old = ["sh", "-c", f"exec -a {MARKER} sleep 0"]
        r = subprocess.run(old, env=env, capture_output=True, text=True, timeout=30)
        self.assertNotEqual(r.returncode, 0, "stand-in does not dispatch by argv[0]")
        self.run_under(gate.target_command(MARKER), env)


def echo(nonce: str, tty: str = "tty", pidns: str = TARGET_PIDNS) -> str:
    return f"{gate.ATTACH_PREFIX}{nonce}:{tty}:{pidns}\r\n"


def transcript(nonce: str, pidns: str = TARGET_PIDNS, marker: str = MARKER) -> str:
    return f"x\r\n PID ARGS\r\n 1 sh -c sleep 100000; exit 0 {marker}\r\n" + echo(nonce, "tty", pidns)


class Attach(unittest.TestCase):
    """Astra R1 P1-5: the attach check needs a TTY and a fresh nonce echo."""

    NONCE = "0123456789abcdef0123456789abcdef"

    def problems(self, out: str, nonce: str | None = None, marker: str = MARKER) -> list[str]:
        return gate.attach_problems(out, nonce or self.NONCE, marker, TARGET_PIDNS, HOST_PIDNS)

    def test_kubectl_args(self) -> None:
        args = gate.attach_debug_args(NS, "interactive")
        self.assertIn("-it", args)
        self.assertIn(f"--target={gate.TARGET_CONTAINER}", args)
        self.assertNotIn("--quiet", args)
        self.assertFalse(any(a.startswith("--attach") for a in args))
        self.assertEqual(args[-3:], ["sh", "-c", gate.ATTACH_SCRIPT])
        self.assertIn("/proc/self/ns/pid", gate.ATTACH_SCRIPT)

    def test_echo_over_tty_passes(self) -> None:
        self.assertEqual(self.problems(transcript(self.NONCE)), [])
        self.assertEqual(gate.attach_echoes(transcript(self.NONCE), self.NONCE), [("tty", TARGET_PIDNS)])

    def test_log_only_output_fails(self) -> None:
        static = f"PID ARGS\n1 sh -c sleep 100000; exit 0 {MARKER}\nRK_KDEBUG_DONE\n"
        self.assertTrue(self.problems(static))
        # The local terminal echo of the typed nonce is not the debugger's echo.
        self.assertTrue(self.problems(static + self.NONCE + "\r\n"))
        # A stale (other) nonce, a missing TTY, the log fallback, no target.
        self.assertTrue(self.problems(static + echo("f" * 32)))
        notty = static + echo(self.NONCE, "notty")
        self.assertTrue(any("TTY" in p for p in self.problems(notty)))
        fallback = f"warning: couldn't attach to pod/target, {gate.ATTACH_FALLBACK_TEXT}: x\n" + transcript(self.NONCE)
        self.assertTrue(self.problems(fallback))
        self.assertTrue(self.problems(echo(self.NONCE)))
        self.assertTrue(self.problems(transcript("static"), "static"))


class PidNamespace(unittest.TestCase):
    """Astra R2 #8: the live `interactive` container's own PID namespace
    (printed over the TTY) must be the intended target container's, and not
    the host's; the target marker is unique per slot."""

    NONCE = "fedcba9876543210fedcba9876543210"

    def problems(self, out: str, target: str = TARGET_PIDNS, host: str = HOST_PIDNS, marker: str = MARKER) -> list[str]:
        return gate.attach_problems(out, self.NONCE, marker, target, host)

    def test_a_debugger_in_the_host_pid_namespace_fails(self) -> None:
        p = self.problems(transcript(self.NONCE, HOST_PIDNS))
        self.assertTrue(any("host PID namespace" in x for x in p), p)

    def test_b_debugger_sharing_another_containers_namespace_fails(self) -> None:
        p = self.problems(transcript(self.NONCE, OTHER_PIDNS))
        self.assertTrue(any("is not the target container's" in x for x in p), p)
        # One good echo does not excuse another from a different namespace.
        mixed = transcript(self.NONCE) + echo(self.NONCE, "tty", OTHER_PIDNS)
        self.assertTrue(self.problems(mixed))

    def test_c_matching_the_targets_non_host_namespace_passes(self) -> None:
        self.assertEqual(self.problems(transcript(self.NONCE, TARGET_PIDNS)), [])

    def test_target_in_the_host_namespace_or_unknown_fails(self) -> None:
        p = self.problems(transcript(self.NONCE, HOST_PIDNS), target=HOST_PIDNS)
        self.assertTrue(any("target container runs in the host PID namespace" in x for x in p), p)
        self.assertTrue(self.problems(transcript(self.NONCE), target=""))
        self.assertTrue(self.problems(transcript(self.NONCE), host=""))

    def test_namespace_not_reported_fails(self) -> None:
        # The R2 script's echo carried no namespace at all.
        old = transcript(self.NONCE).replace(f":tty:{TARGET_PIDNS}", ":tty")
        p = self.problems(old)
        self.assertTrue(any("did not report its PID namespace" in x for x in p), p)
        self.assertTrue(self.problems(transcript(self.NONCE, "net:[4026532501]")))

    def test_another_slots_marker_fails(self) -> None:
        other = gate.target_marker("kdebug-1-36", RUN_NONCE)
        p = self.problems(transcript(self.NONCE, marker=other))
        self.assertTrue(any(MARKER in x and "not visible" in x for x in p), p)
        self.assertTrue(self.problems(transcript(self.NONCE, marker=gate.TARGET_MARKER_PREFIX), marker=gate.TARGET_MARKER_PREFIX))


class AttachScript(unittest.TestCase):
    NONCE = "0123456789abcdef0123456789abcdef"

    def test_script_without_tty_reports_notty(self) -> None:
        r = subprocess.run(
            ["sh", "-c", gate.ATTACH_SCRIPT], input=f"{self.NONCE}\n{gate.ATTACH_QUIT}\n",
            capture_output=True, text=True, timeout=30,
        )  # fmt: skip
        self.assertEqual(r.returncode, 0, r.stderr)
        own = os.readlink("/proc/self/ns/pid")
        self.assertEqual(gate.attach_echoes(r.stdout, self.NONCE), [("notty", own)])
        self.assertTrue(gate.attach_problems(r.stdout, self.NONCE, MARKER, own, "pid:[1]"))

    def test_pty_session_end_to_end(self) -> None:
        """The real driver over `pty.openpty()` against the debugger script,
        with a marked target process in the same PID namespace: the script
        reports its real PID namespace over the TTY, which passes only
        against the matching target namespace that is not the host's."""
        target = subprocess.Popen(gate.target_command(MARKER, 30))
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
            own = os.readlink(f"/proc/{target.pid}/ns/pid")
            self.assertEqual({ns for _, ns in gate.attach_echoes(out, nonce)}, {own}, out)
            # (c) the target's namespace, not the host's: passes.
            self.assertEqual(gate.attach_problems(out, nonce, MARKER, own, "pid:[1]"), [], out)
            # (a) the same live output when that namespace IS the host's: fails.
            self.assertTrue(any("host PID namespace" in p for p in gate.attach_problems(out, nonce, MARKER, own, own)))
            # (b) the live namespace is not the intended target's: fails.
            self.assertTrue(gate.attach_problems(out, nonce, MARKER, OTHER_PIDNS, "pid:[1]"))
            # Another slot's marker is not this slot's.
            self.assertTrue(gate.attach_problems(out, nonce, gate.target_marker("kdebug-1-38", RUN_NONCE), own, "pid:[1]"))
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
        self.assertFalse(any(p is session.proc for p, _ in gate.CHILDREN))


SLEEPER = "import time; time.sleep(60)"
GRACEFUL = "import signal, sys, time; signal.signal(signal.SIGTERM, lambda *a: sys.exit({rc})); time.sleep(60)"
STUBBORN = "import signal, time; signal.signal(signal.SIGTERM, signal.SIG_IGN); time.sleep(60)"


def stand_in_server(code: str, tmp: pathlib.Path, *args: str) -> Any:
    srv = gate.Server(gate.argparse.Namespace(bin_dir=str(tmp)), tmp)
    srv.proc = subprocess.Popen([sys.executable, "-c", code, *args], start_new_session=True)
    srv.proc_start = gate.read_proc_stat(srv.proc.pid).starttime
    time.sleep(0.3)  # let the handler install
    return srv


def wait_file(path: pathlib.Path, proc: Any, timeout: float = 30.0) -> str:
    end = time.monotonic() + timeout
    while not path.exists() or not path.read_text().strip():
        if proc is not None and proc.poll() is not None:
            raise AssertionError(f"{proc.args!r} exited early ({proc.returncode})")
        if time.monotonic() > end:
            raise AssertionError(f"{path} never appeared")
        time.sleep(0.02)
    time.sleep(0.05)
    return path.read_text()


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
        run_dir = gate.PinnedDir.create(self.tmp, "rk-kdebug-")
        (pathlib.Path(run_dir.path) / "data").mkdir()
        mounts = f"tmpfs {run_dir.path}/data tmpfs rw 0 0\n"
        removed: list[int] = []
        failures = gate.remove_dir_verified(run_dir, "run dir", read_mounts=lambda: mounts, remove_tree=lambda: removed.append(1))
        self.assertTrue(any("mounts survive" in f for f in failures), failures)
        self.assertEqual(removed, [])  # removal never attempted
        self.assertTrue(os.path.isdir(run_dir.path))
        run_dir.close()

    def test_realpath_is_checked(self) -> None:
        """A run dir created under a symlinked parent is pinned (and its
        mounts checked) at its canonical path."""
        real_parent = self.tmp / "real"
        real_parent.mkdir()
        link = self.tmp / "link"
        link.symlink_to(real_parent)
        run_dir = gate.PinnedDir.create(link, "rk-kdebug-")
        self.assertEqual(run_dir.parent, os.path.realpath(real_parent))
        (pathlib.Path(run_dir.path) / "data").mkdir()
        mounts = f"tmpfs {os.path.realpath(real_parent)}/{run_dir.name}/data tmpfs rw 0 0\n"
        failures = gate.remove_dir_verified(run_dir, "run dir", read_mounts=lambda: mounts)
        self.assertTrue(any("mounts survive" in f for f in failures), failures)
        self.assertTrue(os.path.isdir(run_dir.path))
        run_dir.close()

    def test_unremoved_run_dir(self) -> None:
        run_dir = gate.PinnedDir.create(self.tmp, "rk-kdebug-")
        failures = gate.remove_dir_verified(run_dir, "run dir", read_mounts=lambda: "", remove_tree=lambda: None)
        self.assertTrue(any("still exists" in f for f in failures), failures)

        def denied() -> None:
            raise PermissionError(13, "denied", run_dir.path)

        failures = gate.remove_dir_verified(run_dir, "run dir", read_mounts=lambda: "", remove_tree=denied)
        self.assertTrue(any("failed" in f for f in failures) and any("still exists" in f for f in failures), failures)
        self.assertEqual(gate.remove_dir_verified(run_dir, "run dir", read_mounts=lambda: ""), [])
        self.assertFalse(os.path.lexists(run_dir.path))
        self.assertTrue(run_dir.removed)
        self.assertEqual(gate.remove_dir_verified(run_dir, "run dir"), [])  # idempotent

    def test_server_group_straggler_is_a_failure_and_killed(self) -> None:
        """A process left in the server's own group after a clean exit."""
        pidfile = self.tmp / "straggler.pid"
        srv = stand_in_server(GROUP_STRAGGLER, self.tmp, str(pidfile))
        straggler = gate.Pinned.open(int(wait_file(pidfile, srv.proc)))
        self.assertIsNotNone(straggler)
        failures = srv.stop()
        self.assertTrue(any("left 1 process(es) in its process group" in f for f in failures), failures)
        self.assertFalse(any("survived" in f for f in failures), failures)
        self.assertEqual(srv.info["exit"], {"how": "sigterm", "rc": 0})
        self.assertFalse(straggler.alive())  # type: ignore[union-attr]

    def test_teardown_failure_fails_the_verdict(self) -> None:
        for code in (GRACEFUL.format(rc=0), GRACEFUL.format(rc=1)):
            run_dir = gate.PinnedDir.create(self.tmp, "run-")
            srv = stand_in_server(code, self.tmp)
            failures: list[str] = []
            out = gate.teardown(srv, run_dir, False, failures)
            v = gate.verdict("node-local", failures, ALL)
            if "exit(1)" in code:
                self.assertEqual(v, gate.VERDICT_FAIL, failures)
                self.assertFalse(out["run_dir_removed"])
                self.assertTrue(os.path.isdir(run_dir.path))
                run_dir.close()
            else:
                self.assertEqual((v, failures), (gate.VERDICT_PASS, []))
                self.assertTrue(out["run_dir_removed"])
                self.assertFalse(os.path.lexists(run_dir.path))


class RunDirPinning(unittest.TestCase):
    """Astra R2 #5: cleanup must never follow a swapped run-dir entry."""

    def setUp(self) -> None:
        self.tmp_obj = tempfile.TemporaryDirectory(prefix="kdebug-pin-")
        self.tmp = pathlib.Path(self.tmp_obj.name)
        self.outside = self.tmp / "outside"
        (self.outside / "keep").mkdir(parents=True)
        (self.outside / "keep" / "sentinel").write_text("precious", encoding="utf-8")

    def tearDown(self) -> None:
        self.tmp_obj.cleanup()

    def outside_intact(self) -> None:
        self.assertEqual((self.outside / "keep" / "sentinel").read_text(encoding="utf-8"), "precious")
        self.assertEqual(sorted(os.listdir(self.outside)), ["keep"])

    def pinned(self) -> Any:
        d = gate.PinnedDir.create(self.tmp, "rk-kdebug-")
        (pathlib.Path(d.path) / "data" / "pods").mkdir(parents=True)
        (pathlib.Path(d.path) / "server.log").write_text("log", encoding="utf-8")
        return d

    def test_created_private_and_pinned(self) -> None:
        d = self.pinned()
        st = os.lstat(d.path)
        self.assertEqual((st.st_dev, st.st_ino), (d.dev, d.ino))
        self.assertEqual(stat_mode(st.st_mode), 0o700)
        self.assertEqual(st.st_uid, os.geteuid())
        self.assertEqual(d.identity_problems(), [])
        self.assertTrue(d.name.startswith("rk-kdebug-"))
        d.close()

    def test_symlink_swap_fails_cleanly_and_leaves_the_outside_dir_untouched(self) -> None:
        d = self.pinned()
        moved = self.tmp / "moved-aside"
        os.rename(d.path, moved)
        os.symlink(self.outside, d.path)  # the run-dir entry now points outside
        # Even with a mount table that is clean for the outside directory:
        failures = gate.remove_dir_verified(d, "run dir", read_mounts=lambda: "")
        self.assertTrue(failures)
        self.assertTrue(all("refusing to remove anything" in f for f in failures), failures)
        self.assertTrue(any("replaced by a symlink" in f for f in failures), failures)
        self.outside_intact()
        self.assertTrue(os.path.islink(d.path))
        self.assertTrue((moved / "server.log").exists())  # the pinned dir itself is untouched too
        # The full verified teardown fails cleanly as well (→ FAIL).
        srv = gate.Server(gate.argparse.Namespace(bin_dir=str(self.tmp)), d.path)
        all_failures: list[str] = []
        out = gate.teardown(srv, d, False, all_failures)
        self.assertFalse(out["run_dir_removed"])
        self.assertTrue(any("replaced by a symlink" in f for f in all_failures), all_failures)
        self.assertEqual(gate.verdict("node-local", all_failures, ALL), gate.VERDICT_FAIL)
        self.outside_intact()
        d.close()

    def test_swap_for_another_directory_is_refused(self) -> None:
        d = self.pinned()
        os.rename(d.path, self.tmp / "moved-aside")
        os.mkdir(d.path)
        (pathlib.Path(d.path) / "other").write_text("x", encoding="utf-8")
        failures = gate.remove_dir_verified(d, "run dir", read_mounts=lambda: "")
        self.assertTrue(any("was replaced" in f for f in failures), failures)
        self.assertTrue((pathlib.Path(d.path) / "other").exists())
        d.close()

    def test_swapped_parent_pathname_is_refused(self) -> None:
        parent = self.tmp / "parent"
        parent.mkdir()
        d = gate.PinnedDir.create(parent, "rk-kdebug-")
        os.rename(parent, self.tmp / "parent-moved")
        os.symlink(self.outside, parent)
        failures = gate.remove_dir_verified(d, "run dir", read_mounts=lambda: "")
        self.assertTrue(failures)
        self.outside_intact()
        self.assertTrue((self.tmp / "parent-moved" / d.name).is_dir())
        d.close()

    def test_removal_never_follows_symlinks_inside(self) -> None:
        d = self.pinned()
        os.symlink(self.outside, pathlib.Path(d.path) / "data" / "escape")
        os.symlink(self.outside / "keep" / "sentinel", pathlib.Path(d.path) / "file-escape")
        self.assertEqual(gate.remove_dir_verified(d, "run dir", read_mounts=lambda: ""), [])
        self.assertFalse(os.path.lexists(d.path))
        self.outside_intact()

    def test_untrusted_parent_is_refused(self) -> None:
        euid = os.geteuid()
        self.assertEqual(gate.parent_trust_problems(0o41777, 0, euid), [])  # /tmp
        self.assertEqual(gate.parent_trust_problems(0o40700, euid, euid), [])
        self.assertTrue(gate.parent_trust_problems(0o40777, euid, euid))  # no sticky bit
        self.assertTrue(gate.parent_trust_problems(0o40775, euid, euid))
        self.assertTrue(gate.parent_trust_problems(0o40755, euid + 1 if euid else 4242, euid))
        self.assertTrue(gate.parent_trust_problems(0o100600, euid, euid))
        shared = self.tmp / "shared"
        shared.mkdir()
        shared.chmod(0o777)
        with self.assertRaises(gate.VerificationError):
            gate.PinnedDir.create(shared, "rk-kdebug-")
        self.assertEqual(os.listdir(shared), [])


def stat_mode(mode: int) -> int:
    return mode & 0o7777


# A server stand-in that starts a separate-pgid "managed runtime": an
# anchor (`process_group(0)`, like managed_rt.rs) whose rt child inherits
# the anchor's group; both carry `--run-dir <rt_dir>` and ignore SIGTERM.
RT_CHILD = "import signal, time; signal.signal(signal.SIGTERM, signal.SIG_IGN); time.sleep(120)"
RT_ANCHOR = (
    "import os, signal, subprocess, sys, time\n"
    "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
    "rt_dir, state, child = sys.argv[2], sys.argv[3], sys.argv[4]\n"
    "rt = subprocess.Popen([sys.executable, '-c', child, '--run-dir', rt_dir])\n"
    "open(state + '/rt.pid', 'w').write(f'{os.getpid()} {rt.pid}')\n"
    "time.sleep(120)\n"
)
RT_SERVER = (
    "import os, signal, subprocess, sys, time\n"
    "mode, rt_dir, state, anchor, child = sys.argv[1:6]\n"
    "subprocess.Popen([sys.executable, '-c', anchor, '--run-dir', rt_dir, state, child], process_group=0)\n"
    "if mode == 'stubborn':\n"
    "    signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
    "else:\n"
    "    signal.signal(signal.SIGTERM, lambda *a: os._exit(0))\n"
    "time.sleep(120)\n"
)
GROUP_STRAGGLER = (
    "import os, signal, subprocess, sys, time\n"
    "c = subprocess.Popen([sys.executable, '-c', 'import signal, time; signal.signal(signal.SIGTERM, signal.SIG_IGN); time.sleep(120)'])\n"
    "open(sys.argv[1], 'w').write(str(c.pid))\n"
    "signal.signal(signal.SIGTERM, lambda *a: os._exit(0))\n"
    "time.sleep(120)\n"
)


class ManagedRuntime(unittest.TestCase):
    """Astra R2 #6: a forced server stop must also stop the managed runtime
    (its own process group) before the runtime dir is removed."""

    def setUp(self) -> None:
        self.tmp_obj = tempfile.TemporaryDirectory(prefix="kdebug-rt-")
        self.tmp = pathlib.Path(self.tmp_obj.name)
        self.leftovers: list[Any] = []

    def tearDown(self) -> None:
        for p in self.leftovers:
            p.signal(signal.SIGKILL)
            p.close()
        self.tmp_obj.cleanup()

    def start(self, mode: str) -> tuple[Any, Any, Any, Any]:
        rt_dir = gate.PinnedDir.create(self.tmp, "rk-kdebug-rt-")
        # What the managed runtime keeps there (recovery record, lock).
        (pathlib.Path(rt_dir.path) / ".rustkube-managed.cgroup").write_text("rk-managed-cgroup v2\n", encoding="utf-8")
        state = self.tmp / "state"
        state.mkdir()
        srv = stand_in_server(RT_SERVER, self.tmp, mode, rt_dir.path, str(state), RT_ANCHOR, RT_CHILD)
        anchor_pid, rt_pid = (int(x) for x in wait_file(state / "rt.pid", srv.proc).split())
        anchor, rt = gate.Pinned.open(anchor_pid), gate.Pinned.open(rt_pid)
        self.assertIsNotNone(anchor)
        self.assertIsNotNone(rt)
        self.leftovers += [anchor, rt]
        # A separate process group (pgid == anchor pid), inherited by rt.
        self.assertEqual((anchor.st.pgid, rt.st.pgid), (anchor_pid, anchor_pid))
        self.assertNotEqual(anchor.st.pgid, os.getpgid(srv.proc.pid))
        watch = gate.ManagedRuntimeWatch(
            lambda argv, cg: gate.runtime_member_matches(argv, cg, rt_dir.path, None), grace=0.5, confirm=10.0,
        )  # fmt: skip
        srv.runtime = watch
        srv.cleanup.append(lambda: gate.remove_dir_verified(rt_dir, "runtime dir", guard=watch.alive_problems))
        return srv, rt_dir, anchor, rt

    def test_forced_stop_terminates_both_process_groups_before_removing_the_runtime_dir(self) -> None:
        srv, rt_dir, anchor, rt = self.start("stubborn")
        srv.stop_timeout = 0.5
        failures = srv.stop()
        self.assertTrue(any("SIGKILL" in f and "ignored SIGTERM" in f for f in failures), failures)
        self.assertTrue(any("managed runtime outlived the server (sigkill)" in f for f in failures), failures)
        self.assertFalse(any("survived" in f or "still alive" in f or "refusing" in f for f in failures), failures)
        self.assertEqual(srv.info["exit"]["how"], "sigkill")
        self.assertFalse(anchor.alive(), "managed-runtime anchor survived the forced stop")
        self.assertFalse(rt.alive(), "managed runtime (anchor's group) survived the forced stop")
        self.assertEqual(len(srv.info["managed_runtime"]["terminated"]), 2, srv.info)
        self.assertFalse(os.path.lexists(rt_dir.path))
        self.assertEqual(gate.verdict("node-local", failures, ALL), gate.VERDICT_FAIL)

    def test_clean_server_exit_leaving_the_runtime_alive_is_a_failure(self) -> None:
        srv, rt_dir, anchor, rt = self.start("graceful")
        failures = srv.stop()
        self.assertEqual(srv.info["exit"], {"how": "sigterm", "rc": 0})
        self.assertTrue(any("managed runtime outlived the server (sigterm)" in f for f in failures), failures)
        self.assertFalse(anchor.alive() or rt.alive())
        self.assertFalse(os.path.lexists(rt_dir.path))

    def test_runtime_dir_kept_while_a_runtime_process_lives(self) -> None:
        srv, rt_dir, anchor, rt = self.start("stubborn")
        srv.stop_timeout = 0.5
        watch = srv.runtime
        watch.terminate = lambda: []  # an unkillable runtime
        failures = srv.stop()
        self.assertTrue(any("managed runtime process still alive" in f and "refusing to remove" in f for f in failures), failures)
        self.assertTrue(os.path.isfile(os.path.join(rt_dir.path, ".rustkube-managed.cgroup")))
        self.assertTrue(anchor.alive() and rt.alive())
        del watch.terminate
        self.assertEqual(watch.terminate(), [])
        self.assertFalse(anchor.alive() or rt.alive())
        self.assertEqual(gate.remove_dir_verified(rt_dir, "runtime dir", guard=watch.alive_problems), [])

    def test_membership_and_proc_stat(self) -> None:
        rt = "/run/rk-kdebug-rt-abc"
        m = gate.runtime_member_matches
        self.assertTrue(m(["rustkube-anchor", "--socket", "a", "--", "rustkube-rt", "--run-dir", rt], "", rt, None))
        self.assertFalse(m(["rustkube-rt", "--run-dir", rt + "x"], "", rt, None))
        self.assertFalse(m(["rustkube-server-single", "--runtime-socket", rt + "/rt.sock"], "", rt, "/rk-kdebug-1"))
        self.assertTrue(m([], "/rk-kdebug-1/rk-managed-1-00/pod-u/ctr-1", rt, "/rk-kdebug-1"))
        self.assertTrue(m([], "/rk-kdebug-1", rt, "/rk-kdebug-1/"))
        self.assertFalse(m([], "/rk-kdebug-10/x", rt, "/rk-kdebug-1"))
        rest = "S 1 77 77 0 -1 4194560 0 0 0 0 0 0 0 0 20 0 1 0 123456 9999 1"
        self.assertEqual(gate.parse_proc_stat(77, f"77 (we ird) (x) {rest}"), gate.ProcStat(77, "S", 1, 77, 123456))
        self.assertIsNone(gate.parse_proc_stat(1, "1 (x) S 0"))
        me = gate.read_proc_stat(os.getpid())
        self.assertEqual((me.ppid, me.pgid), (os.getppid(), os.getpgrp()))
        self.assertIn(os.getpgrp(), gate.ManagedRuntimeWatch.foreign_groups())


# The harness's real `main()` against a stand-in server binary (pinned
# kubectl resolution stubbed). `where` picks the signal's moment:
#   ready    — after readiness (R1 P1-8);
#   launch   — INSIDE the server's `Popen`, before `Server.proc` could be
#              assigned (R2 #7: the handler used to raise there and orphan it);
#   teardown — a SIGTERM and a SIGINT while the teardown is stopping it.
SIGNAL_HARNESS = r"""
import importlib.util, os, pathlib, signal, subprocess, sys, time
spec = importlib.util.spec_from_file_location("g", sys.argv[1])
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
state, where = pathlib.Path(sys.argv[2]), sys.argv[3]
RealPopen = subprocess.Popen

class Popen(RealPopen):
    def __init__(self, args, *a, **kw):
        super().__init__(args, *a, **kw)
        if where == "launch" and "server" in [str(x) for x in args]:
            (state / "child.pid").write_text(str(self.pid))
            os.kill(os.getpid(), signal.SIGTERM)
            time.sleep(1.0)  # the handler runs HERE, before Popen returns

def wait_ready(self, k):
    (state / "child.pid").write_text(str(self.server.proc.pid))
    if where == "ready":
        (state / "ready").write_text("1")
        time.sleep(60)
    raise m.VerificationError("stand-in server never gets ready")

real_stop = m.Server.stop

def stop(self):
    if where == "teardown":
        os.kill(os.getpid(), signal.SIGTERM)
        time.sleep(0.3)
        os.kill(os.getpid(), signal.SIGINT)
        time.sleep(0.3)
    return real_stop(self)

subprocess.Popen = Popen
m.Gate.wait_ready = wait_ready
m.Server.stop = stop
m.resolve_kubectl = lambda slot: (pathlib.Path(sys.executable), "v0.0.0")
sys.exit(m.main(["--kubectl", "1.37", "--work-dir", str(state), "--bin-dir", str(state / "bin")]))
"""

STAND_IN_SERVER = """#!{python}
import signal, sys, time
if "--version" in sys.argv:
    print("rustkube-server-single 0.0.0-stand-in")
    sys.exit(0)
signal.signal(signal.SIGTERM, lambda *a: sys.exit(0))
time.sleep(120)
"""


class Signals(unittest.TestCase):
    """Astra R1 P1-8 / R2 #7: SIGTERM / SIGINT at any moment — after
    readiness, inside the server's launch, during teardown — run the
    verified teardown and leave no child alive."""

    def run_harness(self, where: str, expect_rc: int = 128 + signal.SIGTERM) -> tuple[dict, pathlib.Path, int]:
        tmp_obj = tempfile.TemporaryDirectory(prefix="kdebug-sig-")
        self.addCleanup(tmp_obj.cleanup)
        state = pathlib.Path(tmp_obj.name)
        bindir = state / "bin"
        bindir.mkdir()
        server = bindir / gate.SERVER_BIN
        server.write_text(STAND_IN_SERVER.format(python=sys.executable), encoding="utf-8")
        server.chmod(0o755)
        h = subprocess.Popen(
            [sys.executable, "-c", SIGNAL_HARNESS, str(HERE / "test_kubectl_debug.py"), str(state), where],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )  # fmt: skip
        try:
            if where == "ready":
                wait_file(state / "ready", h)
                child = int((state / "child.pid").read_text())
                self.assertTrue(gate.proc_alive(gate.read_proc_stat(child)))
                h.send_signal(signal.SIGTERM)
            out, err = h.communicate(timeout=60)
        finally:
            if h.poll() is None:
                h.kill()
                h.communicate()
        self.assertEqual(h.returncode, expect_rc, err)
        child = int((state / "child.pid").read_text())
        # Zero surviving children: neither the server stand-in nor anything
        # else whose argv names this run's state directory.
        self.assertFalse(gate.proc_alive(gate.read_proc_stat(child)), f"server stand-in survived ({where})")
        survivors = [
            pid for pid in gate.all_pids()
            if str(state) in " ".join(gate.proc_cmdline(pid)) and gate.proc_alive(gate.read_proc_stat(pid))
        ]  # fmt: skip
        self.assertEqual(survivors, [], f"processes of the run survived ({where})")
        return json.loads(out), state, child

    def test_sigterm_after_readiness_tears_down_the_child(self) -> None:
        report, _, _ = self.run_harness("ready")
        self.assertEqual(report["interrupted"], signal.SIGTERM)
        self.assertEqual(report["verdict"], gate.VERDICT_FAIL)
        self.assertFalse(report["counts_for_gate"])
        self.assertEqual(report["server"]["exit"]["how"], "sigterm")
        self.assertTrue(any("interrupted by SIGTERM" in f for f in report["failures"]), report["failures"])

    def test_sigterm_inside_the_launch_interval_never_orphans_the_server(self) -> None:
        report, _, child = self.run_harness("launch")
        self.assertEqual(report["interrupted"], signal.SIGTERM)
        self.assertEqual(report["server"]["pid"], child)  # registered despite the signal
        self.assertEqual(report["server"]["exit"], {"how": "sigterm", "rc": 0})
        self.assertEqual(report["verdict"], gate.VERDICT_FAIL)
        self.assertTrue(any("interrupted by SIGTERM" in f for f in report["failures"]), report["failures"])

    def test_signals_during_teardown_do_not_cut_it_short(self) -> None:
        report, state, _ = self.run_harness("teardown")
        self.assertEqual(report["interrupted"], signal.SIGTERM)
        self.assertEqual(report["server"]["exit"], {"how": "sigterm", "rc": 0})
        self.assertTrue(any("interrupted by SIGTERM" in f for f in report["failures"]), report["failures"])
        self.assertTrue(any("never gets ready" in f for f in report["failures"]), report["failures"])
        self.assertEqual(report["verdict"], gate.VERDICT_FAIL)

    def test_spawn_registers_before_a_deferred_signal_is_raised(self) -> None:
        restore = gate.install_signal_handlers()
        registered: list[Any] = []

        def register(proc: Any) -> None:
            os.kill(os.getpid(), signal.SIGTERM)
            time.sleep(0.3)  # the handler runs here, inside the section
            registered.append(proc)

        try:
            with self.assertRaises(gate.HarnessInterrupted):
                gate.spawn([sys.executable, "-c", SLEEPER], register=register, start_new_session=True)
            self.assertEqual(len(registered), 1)
            proc = registered[0]
            self.assertTrue(any(p is proc for p, _ in gate.CHILDREN))
            failures = gate.reap_children()
            self.assertTrue(any("still running at teardown" in f for f in failures), failures)
            self.assertIsNotNone(proc.returncode)
            self.assertFalse(any(p is proc for p, _ in gate.CHILDREN))
        finally:
            restore()

    def test_deferred_sections(self) -> None:
        restore = gate.install_signal_handlers()
        try:
            with self.assertRaises(gate.HarnessInterrupted):
                with gate.Deferred():
                    with gate.Deferred():
                        os.kill(os.getpid(), signal.SIGINT)
                        time.sleep(0.2)
                    reached = True  # the inner section's end does not raise
            self.assertTrue(reached)
            self.assertEqual(gate.SIG_STATE.interrupted, signal.SIGINT)
            self.assertIsNone(gate.SIG_STATE.pending)
        finally:
            restore()
        restore = gate.install_signal_handlers()
        try:
            with gate.Deferred(raise_pending=False):
                os.kill(os.getpid(), signal.SIGTERM)
                time.sleep(0.2)
            self.assertEqual(gate.SIG_STATE.pending, signal.SIGTERM)
            self.assertEqual(gate.shielded(lambda: 7), 7)
        finally:
            restore()

    def test_handlers_restore(self) -> None:
        before = signal.getsignal(signal.SIGTERM)
        restore = gate.install_signal_handlers()
        try:
            with self.assertRaises(gate.HarnessInterrupted):
                os.kill(os.getpid(), signal.SIGTERM)
                time.sleep(5)
            # Later signals are only noted: they never cut the teardown short,
            # and no SIG_IGN disposition leaks into children.
            os.kill(os.getpid(), signal.SIGINT)
            time.sleep(0.1)
            self.assertEqual(gate.SIG_STATE.interrupted, signal.SIGTERM)
            self.assertNotEqual(signal.getsignal(signal.SIGTERM), signal.SIG_IGN)
        finally:
            restore()
        self.assertEqual(signal.getsignal(signal.SIGTERM), before)


if __name__ == "__main__":
    unittest.main()
