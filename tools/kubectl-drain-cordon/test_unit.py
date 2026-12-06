#!/usr/bin/env python3
"""Offline unit tests for the `test-kubectl-drain-cordon` gate harness
(`test_kubectl_drain_cordon.py`): argv construction, bootstrap tokens,
Node / Pod / PDB predicates, kubectl output parsers and the manifests.

Run (also under `PYTHONOPTIMIZE=1`; the harness never relies on `assert`):
    python3 -m unittest -v tools/kubectl-drain-cordon/test_unit.py
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import importlib.util
import io
import itertools
import json
import os
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location("drain_gate", HERE / "test_kubectl_drain_cordon.py")
if _spec is None or _spec.loader is None:  # pragma: no cover
    raise ImportError("cannot load test_kubectl_drain_cordon.py")
g = importlib.util.module_from_spec(_spec)
sys.modules["drain_gate"] = g
_spec.loader.exec_module(g)

NS = g.NS


def pod(name: str, node: str = "", *, phase: str = "Running", ready: bool = True, owner: str = "",
        deleting: bool = False) -> dict:
    meta: dict = {"name": name, "namespace": NS, "uid": f"uid-{name}"}
    if owner:
        meta["ownerReferences"] = [{"kind": owner, "name": "x", "controller": True}]
    if deleting:
        meta["deletionTimestamp"] = "2026-12-06T00:00:00Z"
    return {
        "metadata": meta,
        "spec": {"nodeName": node} if node else {},
        "status": {"phase": phase, "conditions": [{"type": "Ready", "status": "True" if ready else "False"}]},
    }


class TokenAndArgv(unittest.TestCase):
    def test_token_shape_and_freshness(self) -> None:
        toks = {g.make_bootstrap_token() for _ in range(50)}
        self.assertEqual(len(toks), 50)
        for t in toks:
            self.assertRegex(t, g.TOKEN_RE)

    def test_token_uses_choice(self) -> None:
        it = itertools.cycle("ab1")
        self.assertEqual(g.make_bootstrap_token(lambda _alpha: next(it)), "ab1ab1.ab1ab1ab1ab1ab1a")

    def test_server_argv(self) -> None:
        a = g.server_argv(Path("/b"), Path("/d"), 6443, 10260, Path("/t"))
        self.assertEqual(a[:3], ["/b/rustkube-server-single", "server", "--single-node"])
        for flag, val in (("--data-dir", "/d"), ("--bind-addr", "127.0.0.1:6443"),
                          ("--metrics-bind-addr", "127.0.0.1:10260"), ("--node-name", g.CP_NODE),
                          ("--bootstrap-token-file", "/t")):
            self.assertEqual(a[a.index(flag) + 1], val)
        self.assertIn("--fake-runtime", a)
        self.assertIn("--no-proxy", a)
        # The token never appears on argv.
        self.assertNotIn("--bootstrap-token", a)

    def test_agent_argv(self) -> None:
        a = g.agent_argv(Path("/b"), Path("/a"), Path("/k"))
        self.assertEqual(a[:2], ["/b/rustkube", "agent"])
        self.assertEqual(a[a.index("--bootstrap-kubeconfig") + 1], "/k")
        self.assertEqual(a[a.index("--node-name") + 1], g.WORKER_NODE)
        self.assertEqual(a[a.index("--data-dir") + 1], "/a")
        self.assertIn("--fake-runtime", a)
        self.assertNotIn("--bootstrap-token", a)

    def test_free_port_bindable(self) -> None:
        p = g.free_port()
        self.assertGreater(p, 0)
        with socket.socket() as s:
            s.bind(("127.0.0.1", p))


class Predicates(unittest.TestCase):
    def test_node_predicates(self) -> None:
        n = {"spec": {"unschedulable": True,
                      "taints": [{"key": g.TAINT_UNSCHEDULABLE, "effect": "NoSchedule"}]},
             "status": {"conditions": [{"type": "Ready", "status": "True"}]}}
        self.assertTrue(g.node_unschedulable(n))
        self.assertTrue(g.has_taint(n, g.TAINT_UNSCHEDULABLE))
        self.assertFalse(g.has_taint(n, g.TAINT_UNSCHEDULABLE, "NoExecute"))
        self.assertTrue(g.node_ready(n))
        bare = {"spec": {}, "status": {}}
        self.assertFalse(g.node_unschedulable(bare))
        self.assertFalse(g.has_taint(bare, g.TAINT_UNSCHEDULABLE))
        self.assertFalse(g.node_ready(bare))
        self.assertFalse(g.node_ready({"status": {"conditions": [{"type": "Ready", "status": "Unknown"}]}}))

    def test_pod_predicates(self) -> None:
        self.assertTrue(g.pod_running_ready(pod("a", "n")))
        self.assertFalse(g.pod_running_ready(pod("a", "n", ready=False)))
        self.assertFalse(g.pod_running_ready(pod("a", "n", phase="Pending")))
        self.assertEqual(g.pod_node(pod("a")), "")
        self.assertEqual(g.owner_kind(pod("a", owner="DaemonSet")), "DaemonSet")
        self.assertEqual(g.owner_kind(pod("a")), "")
        ps = [pod("b", "n1"), pod("a", "n1"), pod("c", "n2"), pod("d", "n2", deleting=True)]
        live = g.live_pods(ps)
        self.assertEqual([p["metadata"]["name"] for p in live], ["b", "a", "c"])
        self.assertEqual(g.pods_by_node(live), {"n1": ["a", "b"], "n2": ["c"]})

    def test_pdb_status(self) -> None:
        pdb = {"metadata": {"generation": 2},
               "status": {"observedGeneration": 2, "disruptionsAllowed": 1, "currentHealthy": 2,
                          "desiredHealthy": 1, "expectedPods": 2}}
        self.assertEqual(g.pdb_status(pdb), {"observed": True, "disruptionsAllowed": 1, "currentHealthy": 2,
                                             "desiredHealthy": 1, "expectedPods": 2})
        stale = {"metadata": {"generation": 2}, "status": {"observedGeneration": 1}}
        self.assertFalse(g.pdb_status(stale)["observed"])
        self.assertFalse(g.pdb_status({"metadata": {}, "status": {}})["observed"])

    def test_condition(self) -> None:
        p = {"status": {"conditions": [{"type": "PodScheduled", "status": "False", "reason": "Unschedulable"}]}}
        self.assertEqual(g.condition(p, "PodScheduled")["reason"], "Unschedulable")
        self.assertIsNone(g.condition(p, "Ready"))
        self.assertIsNone(g.condition({}, "Ready"))


class Parsers(unittest.TestCase):
    def test_node_status_column(self) -> None:
        out = ("NAME              STATUS                     ROLES    AGE   VERSION\n"
               "rk-drain-cp       Ready                      <none>   10s   v1.37.3\n"
               "rk-drain-worker   Ready,SchedulingDisabled   <none>   9s    v1.37.3\n")
        self.assertEqual(g.node_status_column(out, "rk-drain-worker"), "Ready,SchedulingDisabled")
        self.assertEqual(g.node_status_column(out, "rk-drain-cp"), "Ready")
        self.assertEqual(g.node_status_column(out, "missing"), "")
        self.assertEqual(g.node_status_column("", "x"), "")
        self.assertEqual(g.node_status_column("NAME AGE\nx 1s\n", "x"), "")

    def test_parse_drain_output(self) -> None:
        # Matches real pinned kubectl v1.37.3 output: `unreplicatedFilter` overwrites
        # `localStorageFilter`'s warning for ReplicaSet-owned Pods, so only the
        # DaemonSet warning is emitted (no `deleting Pods with local storage` warning).
        stdout = (
            "node/rk-drain-worker already cordoned\n"
            "evicting pod drain-gate/web-1\n"
            "evicting pod drain-gate/web-2\n"
            "evicting pod drain-gate/web-1\n"
            "pod/web-1 evicted\n"
            "pod/web-2 evicted\n"
            "node/rk-drain-worker drained\n"
        )
        stderr = (
            "Warning: ignoring DaemonSet-managed Pods: drain-gate/node-agent-x\n"
            'error when evicting pods/"web-1" -n "drain-gate" (will retry after 5s): '
            "Cannot evict pod as it would violate the pod's disruption budget.\n"
            'error when evicting pods/"web-1" -n "drain-gate" (will retry after 5s): '
            "Cannot evict pod as it would violate the pod's disruption budget.\n"
        )
        p = g.parse_drain_output(stdout, stderr)
        self.assertEqual(p["evicting"], ["drain-gate/web-1", "drain-gate/web-2", "drain-gate/web-1"])
        self.assertEqual(p["evicted"], ["web-1", "web-2"])
        self.assertEqual(p["drained"], ["rk-drain-worker"])
        self.assertEqual(p["cordoned"], ["rk-drain-worker"])
        self.assertEqual(p["ignored_daemonset"], ["drain-gate/node-agent-x"])
        self.assertEqual(p["warnings"], {g.DS_WARNING: ["drain-gate/node-agent-x"]})
        self.assertNotIn(g.LOCAL_STORAGE_WARNING, p["warnings"])
        self.assertEqual(len(p["retries"]), 2)
        self.assertEqual(p["retries"][0], ("drain-gate/web-1", g.PDB_VIOLATION))
        self.assertEqual(p["deleting"], [])

    def test_verify_drain_output_real_v137_no_emptydir_warning(self) -> None:
        """P1-1: real kubectl v1.37.3 omits emptyDir warning for ReplicaSet-owned Pods;
        verify_drain_output must accept DaemonSet-only warning + successful eviction checks."""
        stdout = (
            "node/rk-drain-worker already cordoned\n"
            "evicting pod drain-gate/web-1\n"
            "evicting pod drain-gate/web-2\n"
            "evicting pod drain-gate/web-1\n"
            "pod/web-1 evicted\n"
            "pod/web-2 evicted\n"
            "node/rk-drain-worker drained\n"
        )
        stderr = (
            "Warning: ignoring DaemonSet-managed Pods: drain-gate/node-agent-x\n"
            'error when evicting pods/"web-1" -n "drain-gate" (will retry after 5s): '
            f"{g.PDB_VIOLATION}\n"
            'error when evicting pods/"web-2" -n "drain-gate" (will retry after 5s): '
            f"{g.PDB_VIOLATION}\n"
            'error when evicting pods/"web-1" -n "drain-gate" (will retry after 5s): '
            f"{g.PDB_VIOLATION}\n"
        )
        parsed = g.parse_drain_output(stdout, stderr)
        self.assertNotIn(g.LOCAL_STORAGE_WARNING, parsed["warnings"])
        n429 = g.verify_drain_output(parsed, {"web-1": "uid-1", "web-2": "uid-2"}, "node-agent-x")
        self.assertEqual(n429, 3)

    def test_parse_drain_delete_fallback_and_plain_cordon(self) -> None:
        p = g.parse_drain_output("node/n cordoned\ndeleting pod drain-gate/web-1\npod/web-1 deleted\n", "")
        self.assertEqual(p["cordoned"], ["n"])
        self.assertEqual(p["deleting"], ["drain-gate/web-1"])
        self.assertEqual(p["evicted"], [])
        self.assertEqual(p["ignored_daemonset"], [])

    def test_eviction_response_status_structured(self) -> None:
        log = ('I1206 round_trippers.go:632] "Response" verb="POST" '
               'url="https://127.0.0.1:1/api/v1/namespaces/drain-gate/pods/web-1/eviction" '
               'status="429 Too Many Requests" milliseconds=3\n')
        self.assertEqual(g.eviction_response_status(log, NS, "web-1"), "429 Too Many Requests")
        self.assertEqual(g.eviction_response_status(log, NS, "web-2"), "")

    def test_eviction_response_status_legacy(self) -> None:
        log = ("I1206 round_trippers.go:553] POST https://127.0.0.1:1/api/v1/namespaces/drain-gate/pods/web-1/eviction"
               " 429 Too Many Requests in 4 milliseconds\n")
        self.assertEqual(g.eviction_response_status(log, NS, "web-1"), "429 Too Many Requests")
        self.assertEqual(g.eviction_response_status("", NS, "web-1"), "")

    def test_discovery_has_eviction(self) -> None:
        good = {"resources": [{"name": "pods"}, {"name": "pods/eviction", "group": "policy", "version": "v1",
                                                 "kind": "Eviction"}]}
        self.assertTrue(g.discovery_has_eviction(good))
        bad = {"resources": [{"name": "pods/eviction", "group": "policy", "version": "v1beta1", "kind": "Eviction"}]}
        self.assertFalse(g.discovery_has_eviction(bad))
        self.assertFalse(g.discovery_has_eviction({}))


class Manifests(unittest.TestCase):
    def test_pinned_pod(self) -> None:
        d = g.pinned_pod_doc("p", "n")
        self.assertEqual(d["spec"]["nodeSelector"], {g.HOSTNAME_LABEL: "n"})
        self.assertEqual(d["metadata"]["namespace"], NS)

    def test_deployment(self) -> None:
        d = g.deployment_doc("web", 2, emptydir=True)
        self.assertEqual(d["spec"]["replicas"], 2)
        self.assertEqual(d["spec"]["selector"]["matchLabels"], d["spec"]["template"]["metadata"]["labels"])
        self.assertEqual(d["spec"]["template"]["spec"]["volumes"], [{"name": "scratch", "emptyDir": {}}])
        self.assertNotIn("readinessGates", d["spec"]["template"]["spec"])
        gated = g.deployment_doc("web", 2, emptydir=True, readiness_gate=g.READINESS_GATE)
        self.assertEqual(gated["spec"]["template"]["spec"]["readinessGates"], [{"conditionType": g.READINESS_GATE}])
        self.assertNotIn("volumes", g.deployment_doc("free", 3)["spec"]["template"]["spec"])

    def test_daemonset_and_pdb(self) -> None:
        ds = g.daemonset_doc("node-agent")
        self.assertEqual(ds["kind"], "DaemonSet")
        self.assertEqual(ds["spec"]["selector"]["matchLabels"], {"app": "node-agent"})
        pdb = g.pdb_doc("web-pdb", "web", 2)
        self.assertEqual(pdb["apiVersion"], "policy/v1")
        self.assertEqual(pdb["spec"], {"minAvailable": 2, "selector": {"matchLabels": {"app": "web"}}})
        ev = g.eviction_body(NS, "web-1")
        self.assertEqual((ev["apiVersion"], ev["kind"], ev["metadata"]["name"]), ("policy/v1", "Eviction", "web-1"))


class Helpers(unittest.TestCase):
    def test_check(self) -> None:
        g.check(True, "x")
        with self.assertRaises(g.GateError):
            g.check(False, "boom")

    def test_wait_until(self) -> None:
        seq = iter([None, g.GateError("transient"), 0, "done"])

        def fn():
            v = next(seq)
            if isinstance(v, Exception):
                raise v
            return v

        self.assertEqual(g.wait_until("x", fn, timeout=5, interval=0), "done")
        with self.assertRaises(g.GateError) as cm:
            g.wait_until("never", lambda: None, timeout=0, interval=0)
        self.assertIn("never", str(cm.exception))

    def test_wait_until_propagates_fatal(self) -> None:
        def fn():
            raise g.Fatal("server died")

        with self.assertRaises(g.Fatal):
            g.wait_until("x", fn, timeout=5, interval=0)

    def test_wait_until_propagates_invariant_error(self) -> None:
        calls = 0

        def fn():
            nonlocal calls
            calls += 1
            raise g.InvariantError("concurrent eviction")

        with self.assertRaises(g.InvariantError):
            g.wait_until("x", fn, timeout=5, interval=0)
        self.assertEqual(calls, 1)

    def test_consistently(self) -> None:
        g.consistently("ok", lambda: True, duration=0.05, interval=0.01)
        with self.assertRaises(g.GateError):
            g.consistently("bad", lambda: False, duration=1, interval=0)


class DrainPdbSerialization(unittest.TestCase):
    """P1-2: same-Pod consecutive 429 retries and deterministic non-concurrent eviction."""

    def test_two_initial_429s_on_different_pods_do_not_satisfy_retry_check(self) -> None:
        initial_pair = [
            ("drain-gate/web-1", g.PDB_VIOLATION),
            ("drain-gate/web-2", g.PDB_VIOLATION),
        ]
        self.assertFalse(g.has_same_pod_pdb_retry(initial_pair, min_attempts=2))
        self.assertEqual(g.max_consecutive_pdb_retries_per_pod(initial_pair),
                         {"drain-gate/web-1": 1, "drain-gate/web-2": 1})

        # verify_drain_output must also fail if no single Pod had >= 2 consecutive 429s.
        stdout = (
            "evicting pod drain-gate/web-1\n"
            "evicting pod drain-gate/web-2\n"
            "pod/web-1 evicted\n"
            "pod/web-2 evicted\n"
            "node/rk-drain-worker drained\n"
        )
        stderr = (
            "Warning: ignoring DaemonSet-managed Pods: drain-gate/node-agent-x\n"
            f'error when evicting pods/"web-1" -n "drain-gate" (will retry after 5s): {g.PDB_VIOLATION}\n'
            f'error when evicting pods/"web-2" -n "drain-gate" (will retry after 5s): {g.PDB_VIOLATION}\n'
        )
        with self.assertRaises(g.GateError):
            g.verify_drain_output(g.parse_drain_output(stdout, stderr),
                                  {"web-1": "u1", "web-2": "u2"}, "node-agent-x")

    def test_consecutive_429s_for_same_pod_required(self) -> None:
        # Interleaved non-PDB error breaks the consecutive run for web-1.
        broken = [
            ("drain-gate/web-1", g.PDB_VIOLATION),
            ("drain-gate/web-1", "transient timeout"),
            ("drain-gate/web-1", g.PDB_VIOLATION),
        ]
        self.assertFalse(g.has_same_pod_pdb_retry(broken, min_attempts=2))

        # Same Pod getting 2 consecutive PDB 429s (even interleaved with web-2) passes.
        retried = [
            ("drain-gate/web-1", g.PDB_VIOLATION),
            ("drain-gate/web-2", g.PDB_VIOLATION),
            ("drain-gate/web-1", g.PDB_VIOLATION),
        ]
        self.assertTrue(g.has_same_pod_pdb_retry(retried, min_attempts=2))
        self.assertEqual(g.max_consecutive_pdb_retries_per_pod(retried)["drain-gate/web-1"], 2)

    def test_check_drain_availability_rejects_concurrent_eviction(self) -> None:
        orig_uids = {"uid-web-1", "uid-web-2"}

        # Both original Pods evicted concurrently while replacement is not Ready -> MUST FAIL.
        with self.assertRaises(g.InvariantError):
            g.check_drain_availability([pod("web-rep1", g.CP_NODE, ready=False)], orig_uids)

        # Both original Pods evicted with zero pods live -> MUST FAIL.
        with self.assertRaises(g.InvariantError):
            g.check_drain_availability([], orig_uids)

        # 1 original Ready + 1 unready replacement -> OK (serialized).
        snap = g.check_drain_availability(
            [pod("web-2", g.WORKER_NODE, ready=True), pod("web-rep1", g.CP_NODE, ready=False)],
            orig_uids,
        )
        self.assertEqual(len(snap["surviving_originals"]), 1)
        self.assertEqual(len(snap["ready"]), 1)

        # Both originals gone AFTER rep1 is Ready -> OK.
        snap2 = g.check_drain_availability(
            [pod("web-rep1", g.CP_NODE, ready=True), pod("web-rep2", g.CP_NODE, ready=False)],
            orig_uids,
        )
        self.assertEqual(len(snap2["surviving_originals"]), 0)
        self.assertEqual(len(snap2["ready_replacements"]), 1)

    def _run_mocked_drain(self, *, concurrent_bug: bool) -> str:
        """Drive Gate.test_drain() end-to-end with a deterministic mocked kubectl/Popen."""
        with tempfile.TemporaryDirectory(prefix="rk-drain-sim-") as td:
            work = Path(td)
            state: dict = {
                "stage": "blocked_initial",
                "relaxed": False,
                "rep1_ready": False,
                "rep2_ready": False,
                "poll_ticks": 0,
                "drain_rc": None,
                "stdout_f": None,
                "stderr_f": None,
            }

            class FakeDrainProc:
                def __init__(self, stdout, stderr) -> None:
                    self.pid = 999999
                    self.returncode: int | None = None
                    state["stdout_f"] = stdout
                    state["stderr_f"] = stderr
                    stderr.write(f"Warning: ignoring DaemonSet-managed Pods: {NS}/node-agent-w\n")
                    stderr.write(f'error when evicting pods/"web-1" -n "{NS}" (will retry after 5s): {g.PDB_VIOLATION}\n')
                    stderr.write(f'error when evicting pods/"web-2" -n "{NS}" (will retry after 5s): {g.PDB_VIOLATION}\n')
                    stderr.flush()

                def poll(self) -> int | None:
                    state["poll_ticks"] += 1
                    so, se = state["stdout_f"], state["stderr_f"]
                    if not state["relaxed"] and state["poll_ticks"] >= 2:
                        # Second consecutive 429 on web-1 (actual retry after initial pair).
                        se.write(f'error when evicting pods/"web-1" -n "{NS}" (will retry after 5s): {g.PDB_VIOLATION}\n')
                        se.flush()
                    elif state["relaxed"] and not concurrent_bug and not state["rep1_ready"]:
                        # While rep-1 is held unready, web-2 keeps getting 429.
                        se.write(f'error when evicting pods/"web-2" -n "{NS}" (will retry after 5s): {g.PDB_VIOLATION}\n')
                        se.flush()
                    elif state["relaxed"] and not concurrent_bug and state["rep1_ready"] and self.returncode is None:
                        so.write(
                            f"node/{g.WORKER_NODE} already cordoned\n"
                            f"evicting pod {NS}/web-1\n"
                            f"evicting pod {NS}/web-2\n"
                            "pod/web-1 evicted\n"
                            "pod/web-2 evicted\n"
                            f"node/{g.WORKER_NODE} drained\n"
                        )
                        so.flush()
                        self.returncode = 0
                    elif state["relaxed"] and concurrent_bug and self.returncode is None:
                        so.write(f"node/{g.WORKER_NODE} drained\n")
                        so.flush()
                        self.returncode = 0
                    return self.returncode

                def wait(self, timeout: float | None = None) -> int:
                    if self.returncode is None:
                        self.returncode = -signal.SIGKILL
                    return self.returncode

            class FakeKubectl:
                def __init__(self) -> None:
                    self.env = {}
                    self.secrets: list[str] = []

                def argv(self, *args: str) -> list[str]:
                    return ["kubectl", *args]

                def ok(self, *args: str, stdin: str | None = None, timeout: float = 60) -> str:
                    if args[:3] == ("patch", "pdb", "web-pdb"):
                        state["relaxed"] = True
                        return "poddisruptionbudget.policy/web-pdb patched\n"
                    return ""

                def run(self, *args: str, stdin: str | None = None, timeout: float = 60):
                    if args[:2] == ("patch", "pod"):
                        name = args[2]
                        if name == "web-rep1":
                            state["rep1_ready"] = True
                        elif name == "web-rep2":
                            state["rep2_ready"] = True
                    return subprocess.CompletedProcess(list(args), 0, "", "")

                def pods(self, selector: str) -> list[dict]:
                    if not state["relaxed"]:
                        return [pod("web-1", g.WORKER_NODE), pod("web-2", g.WORKER_NODE)]
                    if concurrent_bug:
                        # Bug: both web-1 and web-2 vanished before rep1 became Ready!
                        return [pod("web-rep1", g.CP_NODE, ready=False), pod("web-rep2", g.CP_NODE, ready=False)]
                    if not state["rep1_ready"]:
                        return [pod("web-2", g.WORKER_NODE, ready=True), pod("web-rep1", g.CP_NODE, ready=False)]
                    if state["rep2_ready"]:
                        return [pod("web-rep1", g.CP_NODE, ready=True), pod("web-rep2", g.CP_NODE, ready=True)]
                    return [pod("web-rep1", g.CP_NODE, ready=True), pod("web-rep2", g.CP_NODE, ready=False)]

                def json(self, *args: str) -> dict:
                    if args[:2] == ("get", "pdb"):
                        if not state["relaxed"]:
                            return {"metadata": {"generation": 1},
                                    "status": {"observedGeneration": 1, "disruptionsAllowed": 0,
                                               "currentHealthy": 2, "desiredHealthy": 2, "expectedPods": 2}}
                        if not state["rep1_ready"]:
                            return {"metadata": {"generation": 2},
                                    "status": {"observedGeneration": 2, "disruptionsAllowed": 0,
                                               "currentHealthy": 1, "desiredHealthy": 1, "expectedPods": 2}}
                        return {"metadata": {"generation": 2},
                                "status": {"observedGeneration": 2, "disruptionsAllowed": 1,
                                           "currentHealthy": 2, "desiredHealthy": 1, "expectedPods": 2}}
                    if args[:3] == ("get", "pods", "-A"):
                        return {"items": [*self.pods("app=web"), pod("node-agent-w", g.WORKER_NODE, owner="DaemonSet")]}
                    if args[:3] == ("get", "pod", "node-agent-w"):
                        return pod("node-agent-w", g.WORKER_NODE, owner="DaemonSet")
                    if args[:2] == ("get", "pod"):
                        return pod(args[2], g.CP_NODE, ready=False)
                    return {}

                def node(self, name: str) -> dict:
                    return {"spec": {"unschedulable": True,
                                     "taints": [{"key": g.TAINT_UNSCHEDULABLE, "effect": "NoSchedule"}]},
                            "status": {"conditions": [{"type": "Ready", "status": "True"}]}}

            gate = g.Gate(FakeKubectl(), work)  # type: ignore[arg-type]
            gate.DRAIN_POLL_INTERVAL_S = 0.0
            gate.original_web = {"web-1": "uid-web-1", "web-2": "uid-web-2"}
            gate.worker_ds = ("node-agent-w", "uid-node-agent-w")

            def fake_popen(_argv, *, stdout, stderr, **_kw):
                return FakeDrainProc(stdout, stderr)

            with mock.patch.object(g.subprocess, "Popen", side_effect=fake_popen), \
                 mock.patch.object(g.os, "killpg", return_value=None):
                return gate.test_drain()

    def test_drain_e2e_concurrent_eviction_fails(self) -> None:
        with self.assertRaises(g.InvariantError) as cm:
            self._run_mocked_drain(concurrent_bug=True)
        self.assertIn("concurrent eviction", str(cm.exception))

    def test_drain_e2e_serialized_eviction_passes(self) -> None:
        detail = self._run_mocked_drain(concurrent_bug=False)
        self.assertIn("serialized 1-by-1 eviction verified", detail)
        self.assertIn("node-agent-w", detail)


class TeardownAndSignals(unittest.TestCase):
    """P1-3: teardown signal deferral, isolated child stops, post-teardown summary/verdict."""

    def test_injected_sigterm_in_agent_stop_still_stops_server_and_fails(self) -> None:
        with tempfile.TemporaryDirectory(prefix="rk-p13-") as td:
            root = Path(td)
            bin_dir = root / "bin"
            bin_dir.mkdir()
            work_base = root / "work"
            report_out = root / "report.json"
            events: list[str] = []

            class FakeProc:
                def __init__(self, name: str, *, raise_sig: int | None = None, rc: int = 0) -> None:
                    self.name = name
                    self.log_path = root / f"{name}.log"
                    self._raise_sig = raise_sig
                    self._rc = rc

                def alive(self) -> bool:
                    return False

                def tail(self, n: int = 40) -> str:
                    return ""

                def stop(self) -> int:
                    events.append(f"{self.name}.stop")
                    # Summary must NOT have been published yet while teardown is running!
                    if report_out.exists():
                        raise AssertionError("report_out written before teardown finished")
                    if self._raise_sig is not None:
                        raise g.Interrupted(self._raise_sig)
                    return self._rc

            class FakeCluster(g.Cluster):
                def __init__(self, _bin_dir: Path, _kubectl: Path, work: Path) -> None:
                    super().__init__(_bin_dir, _kubectl, work)
                    self.agent = FakeProc("agent", raise_sig=signal.SIGTERM)  # type: ignore[assignment]
                    self.server = FakeProc("server", rc=0)  # type: ignore[assignment]

                def start(self):
                    return g.Kubectl(Path("/bin/true"), self.work / "k", self.work)

                def diagnostics(self) -> str:
                    return ""

            class FakeGate:
                def __init__(self, _k, _work: Path) -> None:
                    self.results = [("all steps", "PASS", "ok")]

                def run_all(self) -> None:
                    events.append("gate.run_all")

            with mock.patch.object(g, "resolve_kubectl", return_value=(Path("/bin/true"), "a" * 64)), \
                 mock.patch.object(g, "Cluster", FakeCluster), \
                 mock.patch.object(g, "Gate", FakeGate), \
                 contextlib.redirect_stdout(io.StringIO()), \
                 contextlib.redirect_stderr(io.StringIO()):
                rc = g.main(["--bin-dir", str(bin_dir), "--work-dir", str(work_base),
                             "--report-out", str(report_out)])

            self.assertEqual(events, ["gate.run_all", "agent.stop", "server.stop"])
            self.assertEqual(rc, 128 + signal.SIGTERM)
            rep = json.loads(report_out.read_text())
            self.assertEqual(rep["status"], "FAIL")
            self.assertEqual(rep["aborted_signal"], signal.SIGTERM)
            self.assertTrue(rep["teardown_errors"])
            summary = Path(rep["work_dir"]) / "summary.json"
            self.assertEqual(json.loads(summary.read_text())["status"], "FAIL")

    def test_real_sigterm_deferred_through_teardown_and_marks_fail(self) -> None:
        with tempfile.TemporaryDirectory(prefix="rk-p13-real-") as td:
            root = Path(td)
            bin_dir = root / "bin"
            bin_dir.mkdir()
            report_out = root / "report.json"
            events: list[str] = []

            class FakeProc:
                def __init__(self, name: str, *, send_sigterm: bool = False) -> None:
                    self.name = name
                    self.log_path = root / f"{name}.log"
                    self._send_sigterm = send_sigterm

                def alive(self) -> bool:
                    return False

                def tail(self, n: int = 40) -> str:
                    return ""

                def stop(self) -> int:
                    events.append(f"{self.name}.stop:start")
                    if self._send_sigterm:
                        os.kill(os.getpid(), signal.SIGTERM)
                    events.append(f"{self.name}.stop:end")
                    return 0

            class FakeCluster(g.Cluster):
                def __init__(self, _bin_dir: Path, _kubectl: Path, work: Path) -> None:
                    super().__init__(_bin_dir, _kubectl, work)
                    self.agent = FakeProc("agent", send_sigterm=True)  # type: ignore[assignment]
                    self.server = FakeProc("server")  # type: ignore[assignment]

                def start(self):
                    return g.Kubectl(Path("/bin/true"), self.work / "k", self.work)

                def diagnostics(self) -> str:
                    return ""

            class FakeGate:
                def __init__(self, _k, _work: Path) -> None:
                    self.results = [("all steps", "PASS", "ok")]

                def run_all(self) -> None:
                    pass

            with mock.patch.object(g, "resolve_kubectl", return_value=(Path("/bin/true"), "b" * 64)), \
                 mock.patch.object(g, "Cluster", FakeCluster), \
                 mock.patch.object(g, "Gate", FakeGate), \
                 contextlib.redirect_stdout(io.StringIO()), \
                 contextlib.redirect_stderr(io.StringIO()):
                rc = g.main(["--bin-dir", str(bin_dir), "--report-out", str(report_out)])

            # SIGTERM was deferred: BOTH agent.stop and server.stop finished completely!
            self.assertEqual(events, ["agent.stop:start", "agent.stop:end", "server.stop:start", "server.stop:end"])
            self.assertEqual(rc, 128 + signal.SIGTERM)
            rep = json.loads(report_out.read_text())
            self.assertEqual(rep["status"], "FAIL")
            self.assertEqual(rep["aborted_signal"], signal.SIGTERM)

    def test_nonzero_child_shutdown_marks_fail(self) -> None:
        with tempfile.TemporaryDirectory(prefix="rk-p13-nz-") as td:
            root = Path(td)
            bin_dir = root / "bin"
            bin_dir.mkdir()
            report_out = root / "report.json"

            class FakeProc:
                def __init__(self, name: str, rc: int) -> None:
                    self.name = name
                    self.log_path = root / f"{name}.log"
                    self._rc = rc

                def alive(self) -> bool:
                    return False

                def tail(self, n: int = 40) -> str:
                    return ""

                def stop(self) -> int:
                    return self._rc

            class FakeCluster(g.Cluster):
                def __init__(self, _bin_dir: Path, _kubectl: Path, work: Path) -> None:
                    super().__init__(_bin_dir, _kubectl, work)
                    self.agent = FakeProc("agent", 0)  # type: ignore[assignment]
                    self.server = FakeProc("server", 1)  # type: ignore[assignment]

                def start(self):
                    return g.Kubectl(Path("/bin/true"), self.work / "k", self.work)

                def diagnostics(self) -> str:
                    return ""

            class FakeGate:
                def __init__(self, _k, _work: Path) -> None:
                    self.results = [("all steps", "PASS", "ok")]

                def run_all(self) -> None:
                    pass

            with mock.patch.object(g, "resolve_kubectl", return_value=(Path("/bin/true"), "c" * 64)), \
                 mock.patch.object(g, "Cluster", FakeCluster), \
                 mock.patch.object(g, "Gate", FakeGate), \
                 contextlib.redirect_stdout(io.StringIO()), \
                 contextlib.redirect_stderr(io.StringIO()):
                rc = g.main(["--bin-dir", str(bin_dir), "--report-out", str(report_out)])

            self.assertEqual(rc, 1)
            rep = json.loads(report_out.read_text())
            self.assertEqual(rep["status"], "FAIL")
            self.assertTrue(any("non-zero status 1" in e for e in rep["teardown_errors"]))


class ReportAndIsolation(unittest.TestCase):
    """P1-4: atomic 0600 --report-out, symlink refusal, private 0700 per-run isolation."""

    def test_write_report_atomic_0600_and_refuses_symlinks(self) -> None:
        with tempfile.TemporaryDirectory(prefix="rk-p14-") as td:
            root = Path(td)
            dest = root / "out" / "report.json"
            g.write_report_atomic(dest, '{"status":"PASS"}\n')
            self.assertEqual(stat.S_IMODE(os.lstat(dest).st_mode), 0o600)
            self.assertEqual(dest.read_text(), '{"status":"PASS"}\n')
            # No leftover temp files in destination directory.
            self.assertEqual(list(dest.parent.iterdir()), [dest])

            # Symlink to existing file refused without modifying target.
            victim = root / "victim.txt"
            victim.write_text("do-not-touch")
            link = root / "link.json"
            link.symlink_to(victim)
            with self.assertRaises(g.GateError):
                g.write_report_atomic(link, '{"status":"FAIL"}\n')
            self.assertEqual(victim.read_text(), "do-not-touch")

            # Dangling symlink also refused.
            dangling = root / "dangling.json"
            dangling.symlink_to(root / "nonexistent")
            with self.assertRaises(g.GateError):
                g.write_report_atomic(dangling, '{"status":"FAIL"}\n')
            self.assertFalse((root / "nonexistent").exists())

    def test_main_refuses_symlink_report_out(self) -> None:
        with tempfile.TemporaryDirectory(prefix="rk-p14-sym-") as td:
            root = Path(td)
            bin_dir = root / "bin"
            bin_dir.mkdir()
            victim = root / "victim.json"
            victim.write_text("untouched")
            link = root / "report.json"
            link.symlink_to(victim)
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                rc = g.main(["--bin-dir", str(bin_dir), "--report-out", str(link)])
            self.assertEqual(rc, 1)
            self.assertEqual(victim.read_text(), "untouched")

    def test_per_run_private_0700_dirs_and_no_stale_pass(self) -> None:
        with tempfile.TemporaryDirectory(prefix="rk-p14-iso-") as td:
            root = Path(td)
            work_base = root / "shared-work"
            report_out = root / "report.json"
            bin_dir = root / "bin"
            bin_dir.mkdir()

            d1, id1 = g.create_run_dir(str(work_base))
            d2, id2 = g.create_run_dir(str(work_base))
            self.assertNotEqual(d1, d2)
            self.assertNotEqual(id1, id2)
            self.assertEqual(stat.S_IMODE(os.lstat(d1).st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(os.lstat(d2).st_mode), 0o700)

            # Seed an old PASS at report_out, then run a failing invocation: stale PASS must be overwritten.
            g.write_report_atomic(report_out, json.dumps({"status": "PASS", "run_id": "old-run"}))
            fake_kubectl = root / "fake-kubectl"
            fake_kubectl.write_text("#!/bin/sh\nexit 0\n")
            os.chmod(fake_kubectl, 0o755)
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                rc = g.main(["--bin-dir", str(bin_dir), "--work-dir", str(work_base),
                             "--kubectl", str(fake_kubectl), "--report-out", str(report_out)])
            self.assertEqual(rc, 1)
            rep = json.loads(report_out.read_text())
            self.assertEqual(rep["status"], "FAIL")
            self.assertNotEqual(rep["run_id"], "old-run")
            self.assertTrue(Path(rep["work_dir"]).is_dir())
            self.assertEqual(stat.S_IMODE(os.lstat(rep["work_dir"]).st_mode), 0o700)
            self.assertEqual(json.loads((Path(rep["work_dir"]) / "summary.json").read_text())["status"], "FAIL")

    def test_refuses_preexisting_files_and_symlinks_for_server_log_and_summary(self) -> None:
        with tempfile.TemporaryDirectory(prefix="rk-p14-excl-") as td:
            root = Path(td)
            existing = root / "server.log"
            existing.write_text("preexisting")
            with self.assertRaises(g.GateError):
                g.Proc("server", [sys.executable, "-c", "pass"], existing, {})
            self.assertEqual(existing.read_text(), "preexisting")

            victim = root / "victim.log"
            victim.write_text("secret-target")
            sym_log = root / "sym-server.log"
            sym_log.symlink_to(victim)
            with self.assertRaises(g.GateError):
                g.Proc("server", [sys.executable, "-c", "pass"], sym_log, {})
            self.assertEqual(victim.read_text(), "secret-target")

            existing_sum = root / "summary.json"
            existing_sum.write_text('{"status":"PASS"}')
            with self.assertRaises(g.GateError):
                g.open_exclusive_private(existing_sum, "w", 0o600)

            sym_sum = root / "sym-summary.json"
            sym_sum.symlink_to(victim)
            with self.assertRaises(g.GateError):
                g.open_exclusive_private(sym_sum, "w", 0o600)
            self.assertEqual(victim.read_text(), "secret-target")


class KubectlPinVerification(unittest.TestCase):
    """P1-5: --kubectl override must match pinned v1.37.3 platform SHA-256."""

    def test_unpinned_kubectl_override_fails(self) -> None:
        with tempfile.TemporaryDirectory(prefix="rk-p15-") as td:
            fake = Path(td) / "kubectl"
            fake.write_bytes(b"#!/bin/sh\necho v1.37.3\n")
            os.chmod(fake, 0o755)
            with self.assertRaises(g.GateError) as cm:
                g.resolve_kubectl(str(fake))
            self.assertIn("SHA-256", str(cm.exception))
            self.assertIn(g.KUBECTL_VERSION, str(cm.exception))

    def test_pinned_kubectl_override_passes_when_digest_matches(self) -> None:
        with tempfile.TemporaryDirectory(prefix="rk-p15-ok-") as td:
            fake = Path(td) / "kubectl"
            payload = b"#!/bin/sh\necho pinned\n"
            fake.write_bytes(payload)
            os.chmod(fake, 0o755)
            want = hashlib.sha256(payload).hexdigest()
            with mock.patch.object(g, "expected_kubectl_sha256", return_value=want):
                path, got = g.resolve_kubectl(str(fake))
            self.assertEqual(path, fake)
            self.assertEqual(got, want)


class BootstrapTokenSecurity(unittest.TestCase):
    """P1-6: bootstrap token written directly to 0600 kubeconfig, never in argv or error logs."""

    def test_dummy_token_never_in_subprocess_argv_or_failure_logs(self) -> None:
        dummy_token = "tok123.secret9876543210"
        dummy_ca_b64 = base64.b64encode(b"-----BEGIN CERTIFICATE-----\nFAKE\n-----END CERTIFICATE-----\n").decode()
        captured_argvs: list[list[str]] = []

        with tempfile.TemporaryDirectory(prefix="rk-p16-") as td:
            root = Path(td)
            bin_dir = root / "bin"
            bin_dir.mkdir()
            for name in ("rustkube-server-single", "rustkube"):
                b = bin_dir / name
                b.write_text("#!/bin/sh\nexit 0\n")
                os.chmod(b, 0o755)
            work = root / "run"
            work.mkdir(mode=0o700)

            class FakeProc:
                def __init__(self, name: str, argv: list[str], log_path: Path, _env: dict[str, str]) -> None:
                    self.name = name
                    self.argv = list(argv)
                    self.log_path = log_path
                    captured_argvs.append(list(argv))
                    if name == "server":
                        srv_dir = log_path.parent / "server"
                        srv_dir.mkdir(parents=True, exist_ok=True)
                        (srv_dir / "admin.kubeconfig").write_text("apiVersion: v1\nkind: Config\n")

                def alive(self) -> bool:
                    return True

                def tail(self, n: int = 40) -> str:
                    return f"agent error using token {dummy_token}"

                def stop(self) -> int:
                    return 0

            def fake_subprocess_run(argv, **_kw):
                captured_argvs.append(list(argv))
                args = argv[2:]
                if args[:3] == ["get", "--raw", "/readyz"]:
                    return subprocess.CompletedProcess(argv, 0, "ok\n", "")
                if args[:2] == ["config", "view"]:
                    return subprocess.CompletedProcess(argv, 0, dummy_ca_b64 + "\n", "")
                if args[:2] == ["get", "nodes"]:
                    nodes = {
                        "items": [
                            {"metadata": {"name": g.CP_NODE}, "spec": {},
                             "status": {"conditions": [{"type": "Ready", "status": "True"}]}},
                            {"metadata": {"name": g.WORKER_NODE}, "spec": {},
                             "status": {"conditions": [{"type": "Ready", "status": "True"}]}},
                        ]
                    }
                    return subprocess.CompletedProcess(argv, 0, json.dumps(nodes), "")
                return subprocess.CompletedProcess(argv, 1, "", f"boom --token={dummy_token}")

            cluster = g.Cluster(bin_dir, Path("/usr/bin/kubectl"), work)
            with mock.patch.object(g, "make_bootstrap_token", return_value=dummy_token), \
                 mock.patch.object(g, "Proc", FakeProc), \
                 mock.patch.object(g.subprocess, "run", side_effect=fake_subprocess_run), \
                 contextlib.redirect_stdout(io.StringIO()):
                k = cluster.start()

            # 1. Bootstrap kubeconfig was written directly with 0600 perms and contains the token.
            bk = work / "bootstrap.kubeconfig"
            self.assertTrue(bk.is_file())
            self.assertEqual(stat.S_IMODE(os.lstat(bk).st_mode), 0o600)
            bk_text = bk.read_text()
            self.assertIn(f"token: {dummy_token}", bk_text)
            self.assertIn(f"certificate-authority-data: {dummy_ca_b64}", bk_text)

            # 2. The dummy token NEVER appeared in ANY subprocess argv (server, agent, or kubectl)!
            self.assertTrue(captured_argvs)
            for argv in captured_argvs:
                for arg in argv:
                    self.assertNotIn(dummy_token, arg, f"token leaked in subprocess argv: {argv}")

            # 3. Failing Kubectl.ok() redacts tokens in BOTH argv and stderr!
            with mock.patch.object(
                g.subprocess, "run",
                return_value=subprocess.CompletedProcess(
                    [], 1, "", f"Authorization: Bearer {dummy_token} --token={dummy_token}"
                ),
            ):
                with self.assertRaises(g.GateError) as cm:
                    k.ok("config", "set-credentials", "u", f"--token={dummy_token}")
            self.assertNotIn(dummy_token, str(cm.exception))
            self.assertIn("[REDACTED]", str(cm.exception))

            # 4. Cluster diagnostics also redact the token.
            diag = cluster.diagnostics()
            self.assertNotIn(dummy_token, diag)
            self.assertIn("[REDACTED]", diag)

            # 5. Failing main() never leaks the dummy token into logs or report files.
            report_out = root / "fail-report.json"

            class FailingGate:
                def __init__(self, _k, _work: Path) -> None:
                    self.results = [("secret-step", "FAIL", f"failed with {dummy_token}")]

                def run_all(self) -> None:
                    raise g.GateError(f"boom with token {dummy_token} and --token={dummy_token}")

            out_buf, err_buf = io.StringIO(), io.StringIO()
            with mock.patch.object(g, "resolve_kubectl", return_value=(Path("/bin/true"), "d" * 64)), \
                 mock.patch.object(g, "make_bootstrap_token", return_value=dummy_token), \
                 mock.patch.object(g, "Proc", FakeProc), \
                 mock.patch.object(g.subprocess, "run", side_effect=fake_subprocess_run), \
                 mock.patch.object(g, "Gate", FailingGate), \
                 contextlib.redirect_stdout(out_buf), \
                 contextlib.redirect_stderr(err_buf):
                rc = g.main(["--bin-dir", str(bin_dir), "--report-out", str(report_out)])
            self.assertEqual(rc, 1)
            for blob in (out_buf.getvalue(), err_buf.getvalue(), report_out.read_text()):
                self.assertNotIn(dummy_token, blob)
            rep = json.loads(report_out.read_text())
            self.assertEqual(rep["status"], "FAIL")
            self.assertIn("[REDACTED]", rep["error"])
            self.assertNotIn(dummy_token, (Path(rep["work_dir"]) / "summary.json").read_text())


if __name__ == "__main__":
    unittest.main()
