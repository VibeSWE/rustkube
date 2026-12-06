#!/usr/bin/env python3
"""Unit tests of the `test-kubectl-debug` gate's pure validators (no server,
no kubectl). They use `self.assert*` only, so they also pass (and still
check everything) under `PYTHONOPTIMIZE=1`:

    python3 -m unittest -v tools/kubectl-debug/test_unit.py
    PYTHONOPTIMIZE=1 python3 -m unittest -v tools/kubectl-debug/test_unit.py
"""

from __future__ import annotations

import copy
import importlib.util
import pathlib
import subprocess
import sys
import unittest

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


class Verdicts(unittest.TestCase):
    def test_fake_runtime_never_claims_pass(self) -> None:
        self.assertEqual(gate.verdict("fake-runtime", []), gate.VERDICT_API_PASS)
        self.assertEqual(gate.verdict("node-local", []), gate.VERDICT_PASS)
        self.assertEqual(gate.verdict("node-local", ["x"]), gate.VERDICT_FAIL)
        self.assertEqual(gate.verdict("fake-runtime", ["x"]), gate.VERDICT_FAIL)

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
        self.assertIn(gate.TARGET_MARKER, " ".join(c["command"]))
        self.assertIn("readinessProbe", c)  # the copy must drop it

    def test_images_digest_pinned(self) -> None:
        for image in (gate.DEBUG_IMAGE, gate.COPY_IMAGE):
            repo, digest = image.split("@sha256:")
            self.assertTrue(repo.startswith("registry.k8s.io/e2e-test-images/busybox:"))
            self.assertRegex(digest, r"^[0-9a-f]{64}$")
        self.assertNotEqual(gate.DEBUG_IMAGE, gate.COPY_IMAGE)


if __name__ == "__main__":
    unittest.main()
