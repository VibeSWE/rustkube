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
import errno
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

# Every test (and every `main()` run that retains its work dir on purpose) lives under
# one private per-module temp root, removed in tearDownModule, so failing-run fixtures
# never leak `rk-drain-cordon-run-*` dirs into $TMPDIR.
_TMP_ROOT: str | None = None


def setUpModule() -> None:
    global _TMP_ROOT
    _TMP_ROOT = tempfile.mkdtemp(prefix="rk-drain-cordon-unit-")
    tempfile.tempdir = _TMP_ROOT


def tearDownModule() -> None:
    global _TMP_ROOT
    tempfile.tempdir = None
    if _TMP_ROOT is not None:
        g.shutil.rmtree(_TMP_ROOT, ignore_errors=True)
        _TMP_ROOT = None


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


@contextlib.contextmanager
def _count_report_publications(report_out: Path, on_publish=None):
    """Record (as parsed JSON) every `os.replace()` onto `report_out`: the one and only
    publication point of `--report-out`. `on_publish` runs right after each one."""
    real_replace = os.replace
    pubs: list[dict] = []

    def counting_replace(src, dst, *a, **kw):
        if os.fspath(dst) in (report_out.name, os.fspath(report_out)):
            real_replace(src, dst, *a, **kw)
            pubs.append(json.loads(report_out.read_text()))
            if on_publish is not None:
                on_publish(pubs[-1])
            return None
        return real_replace(src, dst, *a, **kw)

    with mock.patch.object(g.os, "replace", side_effect=counting_replace):
        yield pubs


class PassCluster(g.Cluster):
    """A Cluster whose start/stop are no-ops (no processes)."""

    def start(self):
        return g.Kubectl(Path("/bin/true"), self.work / "k", self.work)

    def stop(self):
        return [], None

    def diagnostics(self) -> str:
        return ""


class SlotGate:
    """A Gate stand-in that reports the client version it was told to expect
    (overridable per pinned version through `client_versions`)."""

    client_versions: dict[str, str] = {}
    seen: list[tuple[str, str]] = []
    on_run = None

    def __init__(self, _k, work, *, expected_version: str | None = None) -> None:
        self.work = work
        self.expected_version = expected_version or ""
        self.client_version = ""
        self.results: list[tuple[str, str, str]] = []
        type(self).seen.append((str(work.path), self.expected_version))

    def run_all(self) -> None:
        if type(self).on_run is not None:
            type(self).on_run(self)
        self.client_version = type(self).client_versions.get(self.expected_version, self.expected_version)
        self.results.append(("discovery", "PASS", f"kubectl {self.client_version}"))


def _slot_gate(client_versions: dict[str, str] | None = None, on_run=None) -> type:
    return type("SlotGateX", (SlotGate,), {"client_versions": dict(client_versions or {}), "seen": [],
                                            "on_run": staticmethod(on_run) if on_run else None})


def _fake_resolve(calls: list[str]):
    def fake(explicit, plat=None, *, slot, stage_dir=None):
        calls.append(slot)
        return Path("/bin/true"), hashlib.sha256(slot.encode()).hexdigest()
    return fake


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
        ahead = {"metadata": {"generation": 2}, "status": {"observedGeneration": 3}}
        self.assertFalse(g.pdb_status(ahead)["observed"])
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

    def _run_mocked_drain(
        self,
        *,
        concurrent_bug: bool = False,
        pdb_unobserved: bool = False,
        rep1_prematurely_ready: bool = False,
        pdb_disruptions_nonzero: bool = False,
        grace_immediate_delete: bool = False,
        grace_skip_wait: bool = False,
        grace_ignored: bool = False,
    ) -> str:
        """Drive Gate.test_drain() end-to-end with a deterministic mocked kubectl/Popen.

        The positive-grace victim `grace-1` (uid-grace-1) is evicted when the drain
        starts; it stays Terminating under its finalizer until the gate releases it.
        Bug knobs: `grace_immediate_delete` (uid vanishes at eviction, watch sees a bare
        DELETED), `grace_skip_wait` (drain completes while the victim is still present),
        `grace_ignored` (first Terminating state has deletionGracePeriodSeconds=0)."""
        with tempfile.TemporaryDirectory(prefix="rk-drain-sim-") as td:
            work = Path(td)
            state: dict = {
                "stage": "blocked_initial",
                "relaxed": False,
                "relaxed_polls": 0,
                "rep1_ready": False,
                "rep2_ready": False,
                "poll_ticks": 0,
                "drain_rc": None,
                "stdout_f": None,
                "stderr_f": None,
                "drain_started": False,
                "grace_released": False,
            }

            def grace_obj(*, terminating: bool) -> dict:
                o = pod("grace-1", g.WORKER_NODE, deleting=terminating)
                o["spec"]["terminationGracePeriodSeconds"] = g.GRACE_PERIOD_S
                if terminating:
                    o["metadata"]["deletionGracePeriodSeconds"] = 0 if grace_ignored else g.GRACE_PERIOD_S
                return o

            class FakeWatch:
                def events(self) -> list[dict]:
                    evs = [{"type": "ADDED", "object": grace_obj(terminating=False)}]
                    if state["drain_started"]:
                        if grace_immediate_delete:
                            evs.append({"type": "DELETED", "object": grace_obj(terminating=True)})
                            return evs
                        evs.append({"type": "MODIFIED", "object": grace_obj(terminating=True)})
                        if state["grace_released"]:
                            evs.append({"type": "DELETED", "object": grace_obj(terminating=True)})
                    return evs

                final_events = events

                def stop(self) -> None:
                    pass

            class FakeDrainProc:
                def __init__(self, stdout, stderr) -> None:
                    self.pid = 999999
                    self.returncode: int | None = None
                    state["stdout_f"] = stdout
                    state["stderr_f"] = stderr
                    state["drain_started"] = True
                    stdout.write(f"evicting pod {NS}/grace-1\n")
                    stdout.flush()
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
                        if rep1_prematurely_ready:
                            # Emit a 429 on web-2 AFTER rep1 already became Ready prematurely.
                            se.write(f'error when evicting pods/"web-2" -n "{NS}" (will retry after 5s): {g.PDB_VIOLATION}\n')
                            se.flush()
                            return self.returncode
                        if not (state["grace_released"] or grace_skip_wait):
                            # kubectl drain is still waiting for the Terminating grace-1 uid.
                            return self.returncode
                        so.write(
                            f"node/{g.WORKER_NODE} already cordoned\n"
                            f"evicting pod {NS}/web-1\n"
                            f"evicting pod {NS}/web-2\n"
                            "pod/web-1 evicted\n"
                            "pod/web-2 evicted\n"
                            "pod/grace-1 evicted\n"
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
                    if args[:3] == ("patch", "pod", "grace-1"):
                        if json.loads(args[-1]) != {"metadata": {"finalizers": None}}:
                            raise AssertionError(f"unexpected grace-1 patch {args}")
                        state["grace_released"] = True
                        return "pod/grace-1 patched\n"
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
                    if selector == f"app={g.GRACE_APP}":
                        if not state["drain_started"]:
                            return [grace_obj(terminating=False)]
                        out = [pod("grace-rep", g.CP_NODE)]  # the ReplicaSet's replacement (new uid)
                        if not (grace_immediate_delete or state["grace_released"]):
                            out.append(grace_obj(terminating=True))
                        return out
                    if not state["relaxed"]:
                        return [pod("web-1", g.WORKER_NODE), pod("web-2", g.WORKER_NODE)]
                    if concurrent_bug:
                        # Bug: both web-1 and web-2 vanished before rep1 became Ready!
                        return [pod("web-rep1", g.CP_NODE, ready=False), pod("web-rep2", g.CP_NODE, ready=False)]
                    state["relaxed_polls"] += 1
                    if rep1_prematurely_ready and state["relaxed_polls"] >= 2:
                        # Phase 2 saw rep1 unready on poll 1; by Phase 3 (before web-2's next
                        # 429 is checked), rep1 is already Ready without releasing the gate!
                        state["rep1_ready"] = True
                        return [pod("web-2", g.WORKER_NODE, ready=True), pod("web-rep1", g.CP_NODE, ready=True)]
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
                        if pdb_unobserved:
                            return {"metadata": {"generation": 2},
                                    "status": {"observedGeneration": 1, "disruptionsAllowed": 0,
                                               "currentHealthy": 1, "desiredHealthy": 1, "expectedPods": 2}}
                        if not state["rep1_ready"]:
                            return {"metadata": {"generation": 2},
                                    "status": {"observedGeneration": 2,
                                               "disruptionsAllowed": 1 if pdb_disruptions_nonzero else 0,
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
            gate.DRAIN_BLOCKED_TIMEOUT_S = 0.05
            gate.GRACE_HOLD_S = 0.05
            gate.original_web = {"web-1": "uid-web-1", "web-2": "uid-web-2"}
            gate.worker_ds = ("node-agent-w", "uid-node-agent-w")
            gate.grace_pod = ("grace-1", "uid-grace-1")
            gate.start_grace_watch = FakeWatch  # type: ignore[method-assign]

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
        self.assertIn(f"grace-1 Terminating with deletionGracePeriodSeconds={g.GRACE_PERIOD_S}", detail)
        self.assertIn("drain kept waiting", detail)

    # -- R3 #3: positive-grace victim ------------------------------------------

    def test_drain_e2e_immediate_deletion_of_grace_victim_fails(self) -> None:
        """An implementation that deletes the evicted positive-grace Pod immediately
        (never observable in Terminating) MUST fail the graceful-termination check."""
        with self.assertRaises(g.InvariantError) as cm:
            self._run_mocked_drain(grace_immediate_delete=True)
        self.assertIn("deleted immediately", str(cm.exception))

    def test_drain_e2e_skipped_wait_fails(self) -> None:
        """kubectl drain completing while the Terminating original uid is still present
        (skipped wait-for-removal) MUST fail."""
        with self.assertRaises(g.InvariantError) as cm:
            self._run_mocked_drain(grace_skip_wait=True)
        self.assertIn("skipped waiting for its removal", str(cm.exception))

    def test_drain_e2e_ignored_positive_grace_period_fails(self) -> None:
        """Terminating with deletionGracePeriodSeconds=0 (positive grace ignored) MUST fail."""
        with self.assertRaises(g.GateError) as cm:
            self._run_mocked_drain(grace_ignored=True)
        self.assertIn("positive grace period ignored", str(cm.exception))

    def test_drain_blocked_phase_fails_on_unobserved_pdb_generation(self) -> None:
        """P1-2 Astra case 1: unobserved PDB generation (observedGeneration != generation) MUST fail."""
        with self.assertRaises(g.GateError) as cm:
            self._run_mocked_drain(pdb_unobserved=True)
        self.assertNotIsInstance(cm.exception, g.InvariantError)
        self.assertIn("timed out", str(cm.exception))

    def test_drain_blocked_phase_fails_if_first_replacement_ready_before_next_429(self) -> None:
        """P1-2 Astra case 2: first replacement already Ready before surviving Pod's next 429 MUST fail."""
        with self.assertRaises(g.InvariantError) as cm:
            self._run_mocked_drain(rep1_prematurely_ready=True)
        self.assertIn("became Ready before its readiness gate was released", str(cm.exception))

    def test_drain_blocked_phase_fails_if_disruptions_allowed_nonzero_while_unready(self) -> None:
        with self.assertRaises(g.InvariantError) as cm:
            self._run_mocked_drain(pdb_disruptions_nonzero=True)
        self.assertIn("disruptionsAllowed=1 != 0", str(cm.exception))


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
                def __init__(self, _bin_dir: Path, _kubectl: Path, work, **kw) -> None:
                    super().__init__(_bin_dir, _kubectl, work, **kw)
                    self.server = FakeProc("server", rc=0)  # type: ignore[assignment]
                    self.agent = FakeProc("agent", raise_sig=signal.SIGTERM)  # type: ignore[assignment]
                    self.procs = [self.server, self.agent]  # type: ignore[list-item]

                def start(self):
                    return g.Kubectl(Path("/bin/true"), self.work / "k", self.work)

                def diagnostics(self) -> str:
                    return ""

            class FakeGate:
                def __init__(self, _k, _work, **_kw) -> None:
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
                def __init__(self, _bin_dir: Path, _kubectl: Path, work, **kw) -> None:
                    super().__init__(_bin_dir, _kubectl, work, **kw)
                    self.server = FakeProc("server")  # type: ignore[assignment]
                    self.agent = FakeProc("agent", send_sigterm=True)  # type: ignore[assignment]
                    self.procs = [self.server, self.agent]  # type: ignore[list-item]

                def start(self):
                    return g.Kubectl(Path("/bin/true"), self.work / "k", self.work)

                def diagnostics(self) -> str:
                    return ""

            class FakeGate:
                def __init__(self, _k, _work, **_kw) -> None:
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
                def __init__(self, _bin_dir: Path, _kubectl: Path, work, **kw) -> None:
                    super().__init__(_bin_dir, _kubectl, work, **kw)
                    self.server = FakeProc("server", 1)  # type: ignore[assignment]
                    self.agent = FakeProc("agent", 0)  # type: ignore[assignment]
                    self.procs = [self.server, self.agent]  # type: ignore[list-item]

                def start(self):
                    return g.Kubectl(Path("/bin/true"), self.work / "k", self.work)

                def diagnostics(self) -> str:
                    return ""

            class FakeGate:
                def __init__(self, _k, _work, **_kw) -> None:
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

    def test_sigterm_inside_report_staging_publishes_fail_once_and_exits_nonzero(self) -> None:
        """P1-3 + R3 #6: SIGTERM arriving while the PASS verdict is being staged (before the
        single publication) MUST publish --report-out exactly once, as FAIL/cancelled=true,
        keep summary.json FAIL, and exit 128+SIGTERM."""
        with tempfile.TemporaryDirectory(prefix="rk-p13-rep-sig-") as td:
            root = Path(td)
            bin_dir = root / "bin"
            bin_dir.mkdir()
            work_base = root / "work"
            report_out = root / "report.json"

            class FakeCluster(g.Cluster):
                def start(self):
                    return g.Kubectl(Path("/bin/true"), self.work / "k", self.work)

                def stop(self):
                    return [], None

                def diagnostics(self) -> str:
                    return ""

            class FakeGate:
                def __init__(self, _k, _work, **_kw) -> None:
                    self.results = [("all steps", "PASS", "ok")]

                def run_all(self) -> None:
                    pass

            real_write_all = g._write_all
            real_stage_report = g.stage_report
            staged_texts: list[str] = []
            calls = 0

            def sigterm_on_first_write(fd: int, data: bytes) -> None:
                nonlocal calls
                calls += 1
                real_write_all(fd, data)
                if calls == 1:
                    os.kill(os.getpid(), signal.SIGTERM)

            def recording_stage_report(dest: Path, text: str):
                staged_texts.append(json.loads(text)["status"])
                return real_stage_report(dest, text)

            out_buf = io.StringIO()
            with mock.patch.object(g, "resolve_kubectl", return_value=(Path("/bin/true"), "e" * 64)), \
                 mock.patch.object(g, "Cluster", FakeCluster), \
                 mock.patch.object(g, "Gate", FakeGate), \
                 mock.patch.object(g, "_write_all", side_effect=sigterm_on_first_write), \
                 mock.patch.object(g, "stage_report", side_effect=recording_stage_report), \
                 _count_report_publications(report_out) as publications, \
                 contextlib.redirect_stdout(out_buf), \
                 contextlib.redirect_stderr(io.StringIO()):
                rc = g.main(["--bin-dir", str(bin_dir), "--work-dir", str(work_base),
                             "--report-out", str(report_out)])

            self.assertEqual(rc, 128 + signal.SIGTERM)
            # The PASS verdict was staged first (hidden temp), the signal landed during that
            # write, so the stale PASS was discarded and FAIL was published, exactly once.
            self.assertEqual(staged_texts, ["PASS", "FAIL"])
            self.assertEqual(len(publications), 1)
            self.assertEqual(publications[0]["status"], "FAIL")
            self.assertEqual(sorted(p.name for p in root.iterdir()), ["bin", "report.json", "work"])
            self.assertNotIn(f"PASS {g.GATE}", out_buf.getvalue())
            rep = json.loads(report_out.read_text())
            self.assertEqual(rep["status"], "FAIL")
            self.assertTrue(rep["cancelled"])
            self.assertEqual(rep["aborted_signal"], signal.SIGTERM)
            summary = json.loads((Path(rep["work_dir"]) / "summary.json").read_text())
            self.assertEqual(summary["status"], "FAIL")
            self.assertTrue(summary["cancelled"])
            self.assertEqual(summary["aborted_signal"], signal.SIGTERM)

    def test_sigterm_inside_workdir_cleanup_marks_fail_and_exits_nonzero(self) -> None:
        """P1-3: SIGTERM arriving during work-directory cleanup MUST rewrite --report-out
        to FAIL/cancelled=true and exit 128+SIGTERM."""
        with tempfile.TemporaryDirectory(prefix="rk-p13-rm-sig-") as td:
            root = Path(td)
            bin_dir = root / "bin"
            bin_dir.mkdir()
            report_out = root / "report.json"

            class FakeCluster(g.Cluster):
                def start(self):
                    return g.Kubectl(Path("/bin/true"), self.work / "k", self.work)

                def stop(self):
                    return [], None

                def diagnostics(self) -> str:
                    return ""

            class FakeGate:
                def __init__(self, _k, _work, **_kw) -> None:
                    self.results = [("all steps", "PASS", "ok")]

                def run_all(self) -> None:
                    pass

            real_rmtree = g.shutil.rmtree

            def sigterm_during_rmtree(path, *args, **kwargs):
                real_rmtree(path, *args, **kwargs)
                os.kill(os.getpid(), signal.SIGTERM)

            out_buf = io.StringIO()
            with mock.patch.object(g, "resolve_kubectl", return_value=(Path("/bin/true"), "f" * 64)), \
                 mock.patch.object(g, "Cluster", FakeCluster), \
                 mock.patch.object(g, "Gate", FakeGate), \
                 mock.patch.object(g.shutil, "rmtree", side_effect=sigterm_during_rmtree), \
                 contextlib.redirect_stdout(out_buf), \
                 contextlib.redirect_stderr(io.StringIO()):
                rc = g.main(["--bin-dir", str(bin_dir), "--report-out", str(report_out)])

            self.assertEqual(rc, 128 + signal.SIGTERM)
            self.assertNotIn(f"PASS {g.GATE}", out_buf.getvalue())
            rep = json.loads(report_out.read_text())
            self.assertEqual(rep["status"], "FAIL")
            self.assertTrue(rep["cancelled"])
            self.assertEqual(rep["aborted_signal"], signal.SIGTERM)

    def test_rmtree_permission_error_fails_run_and_updates_report_out(self) -> None:
        """P1-5 Astra exact test: shutil.rmtree raising PermissionError MUST fail main()
        with non-zero exit code, FAIL verdict in --report-out & summary.json, and report
        the retained work directory."""
        real_rmtree = g.shutil.rmtree
        retained_dir: Path | None = None
        with tempfile.TemporaryDirectory(prefix="rk-p15-rmerr-") as td:
            root = Path(td)
            bin_dir = root / "bin"
            bin_dir.mkdir()
            report_out = root / "report.json"

            class FakeCluster(g.Cluster):
                def start(self):
                    return g.Kubectl(Path("/bin/true"), self.work / "k", self.work)

                def stop(self):
                    return [], None

                def diagnostics(self) -> str:
                    return ""

            class FakeGate:
                def __init__(self, _k, _work, **_kw) -> None:
                    self.results = [("all steps", "PASS", "ok")]

                def run_all(self) -> None:
                    pass

            out_buf = io.StringIO()
            try:
                with mock.patch.object(g, "resolve_kubectl", return_value=(Path("/bin/true"), "1" * 64)), \
                     mock.patch.object(g, "Cluster", FakeCluster), \
                     mock.patch.object(g, "Gate", FakeGate), \
                     mock.patch.object(g.shutil, "rmtree", side_effect=PermissionError("permission denied")), \
                     contextlib.redirect_stdout(out_buf), \
                     contextlib.redirect_stderr(io.StringIO()):
                    rc = g.main(["--bin-dir", str(bin_dir), "--report-out", str(report_out)])

                self.assertEqual(rc, 1)
                self.assertNotIn(f"PASS {g.GATE}", out_buf.getvalue())
                rep = json.loads(report_out.read_text())
                self.assertEqual(rep["status"], "FAIL")
                self.assertTrue(any("failed removing work dir" in e for e in rep["teardown_errors"]))
                retained_dir = Path(rep["work_dir"])
                self.assertTrue(retained_dir.is_dir())
                self.assertIn(f"work dir kept: {retained_dir}", out_buf.getvalue())
                summary = json.loads((retained_dir / "summary.json").read_text())
                self.assertEqual(summary["status"], "FAIL")
                self.assertTrue(any("failed removing work dir" in e for e in summary["teardown_errors"]))
            finally:
                if retained_dir is not None and retained_dir.exists():
                    real_rmtree(retained_dir, ignore_errors=True)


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
            self.assertEqual(stat.S_IMODE(os.lstat(d1.path).st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(os.lstat(d2.path).st_mode), 0o700)
            for d in (d1, d2):
                d.close()
                d.parent.close()

            # Seed an old PASS at report_out, then run a failing invocation: stale PASS must be overwritten.
            g.write_report_atomic(report_out, json.dumps({"status": "PASS", "run_id": "old-run"}))
            fake_kubectl = root / "fake-kubectl"
            fake_kubectl.write_text("#!/bin/sh\nexit 0\n")
            os.chmod(fake_kubectl, 0o755)
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                rc = g.main(["--bin-dir", str(bin_dir), "--work-dir", str(work_base), "--slot", "1.37",
                             "--kubectl", str(fake_kubectl), "--report-out", str(report_out)])
            self.assertEqual(rc, 1)
            rep = json.loads(report_out.read_text())
            self.assertEqual(rep["status"], "FAIL")
            self.assertIn("does not match skew slot 1.37", rep["error"])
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

    def test_report_out_oserror_records_fail_in_summary_json(self) -> None:
        """P1-4: if writing --report-out raises OSError, summary.json MUST record FAIL
        with the publication error (never stale PASS), and main() must exit 1."""
        with tempfile.TemporaryDirectory(prefix="rk-p14-puberr-") as td:
            root = Path(td)
            bin_dir = root / "bin"
            bin_dir.mkdir()
            work_base = root / "work"
            report_out = root / "out" / "report.json"

            class FakeCluster(g.Cluster):
                def start(self):
                    return g.Kubectl(Path("/bin/true"), self.work / "k", self.work)

                def stop(self):
                    return [], None

                def diagnostics(self) -> str:
                    return ""

            class FakeGate:
                def __init__(self, _k, _work, **_kw) -> None:
                    self.results = [("all steps", "PASS", "ok")]

                def run_all(self) -> None:
                    pass

            out_buf = io.StringIO()
            with mock.patch.object(g, "resolve_kubectl", return_value=(Path("/bin/true"), "2" * 64)), \
                 mock.patch.object(g, "Cluster", FakeCluster), \
                 mock.patch.object(g, "Gate", FakeGate), \
                 mock.patch.object(g, "stage_report", side_effect=OSError("disk full")), \
                 contextlib.redirect_stdout(out_buf), \
                 contextlib.redirect_stderr(io.StringIO()):
                rc = g.main(["--bin-dir", str(bin_dir), "--work-dir", str(work_base),
                             "--report-out", str(report_out)])

            self.assertEqual(rc, 1)
            self.assertNotIn(f"PASS {g.GATE}", out_buf.getvalue())
            run_dirs = [p for p in work_base.iterdir() if p.is_dir()]
            self.assertEqual(len(run_dirs), 1)
            summary = json.loads((run_dirs[0] / "summary.json").read_text())
            self.assertEqual(summary["status"], "FAIL")
            self.assertTrue(any("failed writing --report-out" in e and "disk full" in e
                                for e in summary["teardown_errors"]))

            # Also verify without --work-dir/--keep: run_dir is retained with FAIL summary.json.
            out_buf2 = io.StringIO()
            kept_dir: Path | None = None
            try:
                with mock.patch.object(g, "resolve_kubectl", return_value=(Path("/bin/true"), "3" * 64)), \
                     mock.patch.object(g, "Cluster", FakeCluster), \
                     mock.patch.object(g, "Gate", FakeGate), \
                     mock.patch.object(g, "stage_report", side_effect=OSError("disk full")), \
                     contextlib.redirect_stdout(out_buf2), \
                     contextlib.redirect_stderr(io.StringIO()):
                    rc2 = g.main(["--bin-dir", str(bin_dir), "--report-out", str(report_out)])
                self.assertEqual(rc2, 1)
                self.assertNotIn(f"PASS {g.GATE}", out_buf2.getvalue())
                for line in out_buf2.getvalue().splitlines():
                    if "work dir kept: " in line:
                        kept_dir = Path(line.split("work dir kept: ", 1)[1].strip())
                self.assertIsNotNone(kept_dir)
                if kept_dir is None:  # pragma: no cover
                    self.fail("expected work dir kept line in stdout")
                summary2 = json.loads((kept_dir / "summary.json").read_text())
                self.assertEqual(summary2["status"], "FAIL")
                self.assertTrue(any("failed writing --report-out" in e and "disk full" in e
                                    for e in summary2["teardown_errors"]))
            finally:
                if kept_dir is not None and kept_dir.exists():
                    g.shutil.rmtree(kept_dir, ignore_errors=True)


class KubectlPinVerification(unittest.TestCase):
    """P1-1 / P1-5: --kubectl override must resolve to canonical absolute path and match
    pinned v1.37.3 platform SHA-256."""

    def test_unpinned_kubectl_override_fails(self) -> None:
        with tempfile.TemporaryDirectory(prefix="rk-p15-") as td:
            fake = Path(td) / "kubectl"
            fake.write_bytes(b"#!/bin/sh\necho v1.37.3\n")
            os.chmod(fake, 0o755)
            for slot in g.SKEW_SLOTS.values():
                with self.assertRaises(g.GateError) as cm:
                    g.resolve_kubectl(str(fake), slot=slot)
                self.assertIn("SHA-256", str(cm.exception))
                self.assertIn(g.pinned_kubectl_version(slot), str(cm.exception))

    def test_pinned_kubectl_override_passes_when_digest_matches(self) -> None:
        with tempfile.TemporaryDirectory(prefix="rk-p15-ok-") as td:
            fake = Path(td) / "kubectl"
            payload = b"#!/bin/sh\necho pinned\n"
            fake.write_bytes(payload)
            os.chmod(fake, 0o755)
            want = hashlib.sha256(payload).hexdigest()
            with mock.patch.object(g, "expected_kubectl_sha256", return_value=want):
                path, got = g.resolve_kubectl(str(fake), slot="1.37")
            self.assertTrue(path.is_absolute())
            self.assertEqual(path, fake.resolve())
            self.assertEqual(got, want)

    def test_relative_dot_slash_kubectl_resolves_to_absolute_argv0(self) -> None:
        """P1-1: passing `--kubectl ./kubectl` must resolve to an absolute canonical path
        BEFORE hashing (and stage privately in run_dir in main()) so argv[0] is ALWAYS an
        absolute path and never bare `"kubectl"` searching PATH."""
        with tempfile.TemporaryDirectory(prefix="rk-p11-rel-") as td:
            root = Path(td)
            local_kubectl = root / "kubectl"
            payload = b"#!/bin/sh\necho LOCAL_VERIFIED_KUBECTL\n"
            local_kubectl.write_bytes(payload)
            os.chmod(local_kubectl, 0o755)
            want = hashlib.sha256(payload).hexdigest()

            decoy_dir = root / "decoy-bin"
            decoy_dir.mkdir()
            decoy_kubectl = decoy_dir / "kubectl"
            decoy_kubectl.write_bytes(b"#!/bin/sh\necho DECOY_PATH_KUBECTL\n")
            os.chmod(decoy_kubectl, 0o755)

            bin_dir = root / "bin"
            bin_dir.mkdir()
            report_out = root / "report.json"

            # Direct Kubectl() also refuses relative binary paths.
            with self.assertRaises(g.GateError):
                g.Kubectl(Path("./kubectl"), root / "kc", root)

            old_cwd = os.getcwd()
            old_path = os.environ.get("PATH", "")
            seen_argv0: list[str] = []
            seen_output: list[str] = []
            try:
                os.chdir(root)
                os.environ["PATH"] = f"{decoy_dir}:{old_path}"

                # 1. Direct resolve_kubectl("./kubectl") returns canonical absolute path.
                with mock.patch.object(g, "expected_kubectl_sha256", return_value=want):
                    resolved_path, got_sha = g.resolve_kubectl("./kubectl", slot="1.37")
                self.assertTrue(resolved_path.is_absolute())
                self.assertEqual(resolved_path, local_kubectl.resolve())
                self.assertEqual(got_sha, want)
                k_direct = g.Kubectl(resolved_path, root / "kc", root)
                self.assertTrue(Path(k_direct.argv("version")[0]).is_absolute())
                self.assertNotEqual(k_direct.argv("version")[0], "kubectl")

                # 2. Full main(["--kubectl", "./kubectl", ...]) stages immutable copy & uses
                #    that exact absolute path as argv[0], never searching PATH.
                class CapturingCluster(g.Cluster):
                    def start(self):
                        k = g.Kubectl(self.kubectl_bin, self.work / "admin.kubeconfig", self.work)
                        argv0 = k.argv("version")[0]
                        seen_argv0.append(argv0)
                        seen_output.append(k.ok("version").strip())
                        return k

                    def stop(self):
                        return [], None

                    def diagnostics(self) -> str:
                        return ""

                class PassGate:
                    def __init__(self, _k, _work, **_kw) -> None:
                        self.results = [("ok", "PASS", "ok")]

                    def run_all(self) -> None:
                        pass

                with mock.patch.object(g, "expected_kubectl_sha256", return_value=want), \
                     mock.patch.object(g, "Cluster", CapturingCluster), \
                     mock.patch.object(g, "Gate", PassGate), \
                     contextlib.redirect_stdout(io.StringIO()), \
                     contextlib.redirect_stderr(io.StringIO()):
                    rc = g.main(["--bin-dir", str(bin_dir), "--slot", "1.37", "--kubectl", "./kubectl",
                                 "--report-out", str(report_out)])
            finally:
                os.chdir(old_cwd)
                os.environ["PATH"] = old_path

            self.assertEqual(rc, 0)
            self.assertEqual(len(seen_argv0), 1)
            self.assertTrue(os.path.isabs(seen_argv0[0]), f"argv[0] was not absolute: {seen_argv0[0]!r}")
            self.assertNotEqual(seen_argv0[0], "kubectl")
            self.assertEqual(seen_output, ["LOCAL_VERIFIED_KUBECTL"])
            rep = json.loads(report_out.read_text())
            self.assertEqual([r["kubectl_sha256"] for r in rep["slots"]], [want])
            self.assertEqual(rep["status"], "PASS")
            # A single-slot run never counts for gate sign-off (n-1 / n+1 never ran).
            self.assertFalse(rep["counts_for_gate"])
            self.assertTrue(any("missing skew slot 1.36" in b for b in rep["signoff_blockers"]))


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
                def __init__(self, name: str, argv: list[str], log_path: Path, _env: dict[str, str],
                             secrets_to_mask=(), **_kw) -> None:
                    self.name = name
                    self.argv = list(argv)
                    self.log_path = log_path
                    self.secrets_to_mask = list(secrets_to_mask)
                    captured_argvs.append(list(argv))
                    if dummy_token not in self.secrets_to_mask:
                        raise AssertionError(f"Proc({name}) did not receive bootstrap token in secrets_to_mask")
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
                def __init__(self, _k, _work, **_kw) -> None:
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

    def test_real_proc_redacts_credentials_before_hitting_log_file(self) -> None:
        """P1-6: real (unmocked) Proc streams child stdout/stderr through a redactor pipe
        into a 0600 log file so credentials NEVER appear in retained log file bytes."""
        dummy_token = "tok999.secret1122334455"
        bearer_sec = "eyJ.super-secret-bearer.sig"
        flag_sec = "flag-secret-987654"
        pass_sec = "pw-secret-abcdef"
        yaml_sec = "yaml-secret-xyz789"
        child_script = (
            "import sys\n"
            f"print('bootstrapping agent with {dummy_token}', flush=True)\n"
            f"print('Authorization: Bearer {bearer_sec}', file=sys.stderr, flush=True)\n"
            f"print('args --token={flag_sec} --password {pass_sec}', flush=True)\n"
            f"print('token: {yaml_sec}', file=sys.stderr, flush=True)\n"
            f"sys.stdout.write('no-newline-tail {dummy_token}')\n"
            "sys.stdout.flush()\n"
        )
        with tempfile.TemporaryDirectory(prefix="rk-p16-realproc-") as td:
            log_path = Path(td) / "agent.log"
            proc = g.Proc(
                "agent",
                [sys.executable, "-c", child_script],
                log_path,
                dict(os.environ),
                secrets_to_mask=[dummy_token],
            )
            proc.p.wait(timeout=5.0)
            rc = proc.stop(grace=5.0)
            self.assertEqual(rc, 0)
            self.assertEqual(stat.S_IMODE(os.lstat(log_path).st_mode), 0o600)
            raw_bytes = log_path.read_bytes()
            for secret in (dummy_token, bearer_sec, flag_sec, pass_sec, yaml_sec):
                self.assertNotIn(secret.encode("utf-8"), raw_bytes,
                                 f"secret {secret!r} leaked into retained log file bytes")
            text = raw_bytes.decode("utf-8")
            self.assertIn("bootstrapping agent with [REDACTED]", text)
            self.assertIn("Authorization: Bearer [REDACTED]", text)
            self.assertIn("--token=[REDACTED]", text)
            self.assertIn("--password [REDACTED]", text)
            self.assertIn("token: [REDACTED]", text)
            self.assertIn("no-newline-tail [REDACTED]", text)

            # Early-exit child: tail() called BEFORE stop() still drains & redacts output.
            crash_log = Path(td) / "server.log"
            crash_proc = g.Proc(
                "server",
                [sys.executable, "-c", f"import sys; print('fatal {dummy_token}', file=sys.stderr); sys.exit(2)"],
                crash_log,
                dict(os.environ),
                secrets_to_mask=[dummy_token],
            )
            crash_proc.p.wait(timeout=5.0)
            tail = crash_proc.tail()
            crash_proc.stop()
            self.assertIn("fatal [REDACTED]", tail)
            self.assertNotIn(dummy_token, tail)
            self.assertNotIn(dummy_token.encode("utf-8"), crash_log.read_bytes())


# ---------------------------------------------------------------------------
# Astra R3 #3: positive-grace victim (pure checks; e2e is in DrainPdbSerialization)
# ---------------------------------------------------------------------------


def _ev(typ: str, uid: str = "u1", *, dts: str | None = None, dgps: int | None = None) -> dict:
    md: dict = {"name": "grace-1", "namespace": NS, "uid": uid}
    if dts:
        md["deletionTimestamp"] = dts
    if dgps is not None:
        md["deletionGracePeriodSeconds"] = dgps
    return {"type": typ, "object": {"kind": "Pod", "metadata": md}}


class GracefulTermination(unittest.TestCase):
    def test_grace_deployment_manifest(self) -> None:
        d = g.deployment_doc(g.GRACE_APP, 1, grace_period=g.GRACE_PERIOD_S)
        self.assertGreater(g.GRACE_PERIOD_S, 0)
        self.assertEqual(d["spec"]["template"]["spec"]["terminationGracePeriodSeconds"], g.GRACE_PERIOD_S)
        self.assertEqual(g.deployment_doc("web", 2)["spec"]["template"]["spec"]["terminationGracePeriodSeconds"], 0)

    def test_parse_watch_stream(self) -> None:
        a, b = _ev("ADDED"), _ev("MODIFIED", dts="t", dgps=30)
        text = json.dumps(a, indent=2) + "\n" + json.dumps(b) + "\n" + '{"type": "DELETED", "obj'
        self.assertEqual(g.parse_watch_stream(text), [a, b])  # partial trailing doc ignored
        self.assertEqual(g.parse_watch_stream(""), [])
        self.assertEqual(g.parse_watch_stream('{"kind": "List"}\n'), [])

    def test_graceful_termination_passes(self) -> None:
        evs = [_ev("ADDED"), _ev("ADDED", uid="other"), _ev("MODIFIED", dts="t1", dgps=30),
               _ev("MODIFIED", dts="t2", dgps=0), _ev("DELETED", dts="t2", dgps=0)]
        out = g.check_graceful_termination(evs, "u1", 30)
        self.assertEqual(out["deletionGracePeriodSeconds"], 30)

    def test_immediate_deletion_fails(self) -> None:
        for evs in ([_ev("ADDED"), _ev("DELETED")],
                    [_ev("ADDED"), _ev("DELETED", dts="t", dgps=0)]):
            with self.assertRaises(g.GateError) as cm:
                g.check_graceful_termination(evs, "u1", 30)
            self.assertIn("deleted immediately", str(cm.exception))

    def test_ignored_grace_period_fails(self) -> None:
        with self.assertRaises(g.GateError) as cm:
            g.check_graceful_termination([_ev("ADDED"), _ev("MODIFIED", dts="t", dgps=0), _ev("DELETED")], "u1", 30)
        self.assertIn("positive grace period ignored", str(cm.exception))

    def test_never_terminating_or_never_removed_fails(self) -> None:
        with self.assertRaises(g.GateError):
            g.check_graceful_termination([_ev("ADDED")], "u1", 30)
        with self.assertRaises(g.GateError) as cm:
            g.check_graceful_termination([_ev("ADDED"), _ev("MODIFIED", dts="t", dgps=30)], "u1", 30)
        self.assertIn("never removed", str(cm.exception))
        with self.assertRaises(g.GateError):
            g.check_graceful_termination([_ev("ADDED", uid="other")], "u1", 30)
        with self.assertRaises(g.GateError):
            g.check_graceful_termination([], "u1", 0)


# ---------------------------------------------------------------------------
# Astra R3 #2: every kubectl skew slot runs, each against its own pin
# ---------------------------------------------------------------------------


class SkewSlots(unittest.TestCase):
    VERSIONS = json.loads((g.SKEW_DIR / "versions.json").read_text())

    def test_versions_json_pins_all_three_skew_slots(self) -> None:
        self.assertEqual(g.SKEW_SLOTS, {"n-1": "1.36", "n": "1.37", "n+1": "1.38"})
        for role, slot in g.SKEW_SLOTS.items():
            want = self.VERSIONS["kubectl"][slot]["version"]
            self.assertTrue(want.startswith(f"v{slot}."), (role, want))
            self.assertEqual(g.pinned_kubectl_version(slot), want)
            for plat in ("linux/amd64", "linux/arm64"):
                self.assertEqual(g.expected_kubectl_sha256(plat, slot=slot),
                                 self.VERSIONS["kubectl"][slot]["artifacts"][plat]["sha256"])
        # Three distinct pins (a fixed 1.37.3 for every slot was the R3 bug).
        self.assertEqual(len({g.pinned_kubectl_version(s) for s in g.SKEW_SLOTS.values()}), 3)
        self.assertEqual(len({g.expected_kubectl_sha256("linux/amd64", slot=s) for s in g.SKEW_SLOTS.values()}), 3)

    def test_missing_or_mismatched_slot_in_versions_json_fails(self) -> None:
        missing = json.loads(json.dumps(self.VERSIONS))
        del missing["kubectl"]["1.38"]
        with self.assertRaises(g.GateError) as cm:
            g.expected_kubectl_sha256("linux/amd64", slot="1.38", versions=missing)
        self.assertIn("missing skew slot n+1", str(cm.exception))
        wrong = json.loads(json.dumps(self.VERSIONS))
        wrong["kubectl"]["1.36"]["version"] = "v1.37.3"
        with self.assertRaises(g.GateError) as cm:
            g.pinned_kubectl_version("1.36", versions=wrong)
        self.assertIn("is not a v1.36.x build", str(cm.exception))
        with self.assertRaises(g.GateError):
            g.skew_slot_spec("1.35")

    def test_slot_selection(self) -> None:
        self.assertEqual(g.parse_slot_selection("all", None), ["1.36", "1.37", "1.38"])
        self.assertEqual(g.parse_slot_selection(None, None), ["1.36", "1.37", "1.38"])
        self.assertEqual(g.parse_slot_selection("1.38,1.36", None), ["1.36", "1.38"])
        self.assertEqual(g.parse_slot_selection("all", ["1.37"]), ["1.37"])
        for bad in ("1.35", "1.36,1.36", "", "latest"):
            with self.assertRaises(g.GateError):
                g.parse_slot_selection(bad, None)

    def test_kubectl_overrides(self) -> None:
        all_slots = ["1.36", "1.37", "1.38"]
        self.assertEqual(g.parse_kubectl_overrides(["1.36=/a/kubectl", "1.38=/b=c"], all_slots),
                         {"1.36": "/a/kubectl", "1.38": "/b=c"})
        self.assertEqual(g.parse_kubectl_overrides(["/x/kubectl"], ["1.37"]), {"1.37": "/x/kubectl"})
        with self.assertRaises(g.GateError):  # bare path is ambiguous with 3 slots
            g.parse_kubectl_overrides(["/x/kubectl"], all_slots)
        with self.assertRaises(g.GateError):  # override for an unselected slot
            g.parse_kubectl_overrides(["1.38=/x"], ["1.37"])
        with self.assertRaises(g.GateError):
            g.parse_kubectl_overrides(["1.37=/x", "1.37=/y"], all_slots)

    def _results(self, **over: dict) -> list[dict]:
        out = []
        for role, slot in g.SKEW_SLOTS.items():
            v = g.pinned_kubectl_version(slot)
            r = {"slot": slot, "role": role, "kubectl": v, "client_version": v, "status": "PASS"}
            r.update(over.get(slot.replace(".", "_"), {}))
            out.append(r)
        return out

    def test_gate_signoff_requires_every_slot_with_its_own_version(self) -> None:
        ok, blockers = g.gate_signoff(self._results())
        self.assertTrue(ok, blockers)
        # Missing slot.
        ok, blockers = g.gate_signoff([r for r in self._results() if r["slot"] != "1.38"])
        self.assertFalse(ok)
        self.assertIn("missing skew slot 1.38 (n+1)", blockers)
        # Client-version mismatch (e.g. the 1.37.3 binary run in the 1.36 slot).
        ok, blockers = g.gate_signoff(self._results(**{"1_36": {"client_version": "v1.37.3"}}))
        self.assertFalse(ok)
        self.assertTrue(any("client version 'v1.37.3' != pinned 'v1.36" in b for b in blockers), blockers)
        # A failed slot.
        ok, blockers = g.gate_signoff(self._results(**{"1_37": {"status": "FAIL"}}))
        self.assertFalse(ok)
        # Duplicate slot.
        ok, _ = g.gate_signoff([*self._results(), self._results()[0]])
        self.assertFalse(ok)

    def test_gate_discovery_step_validates_each_slots_own_pin(self) -> None:
        class FakeK:
            def __init__(self, git_version: str) -> None:
                self.git_version = git_version
                self.secrets: list[str] = []

            def ok(self, *args: str, **_kw) -> str:
                if args[0] == "version":
                    return json.dumps({"clientVersion": {"gitVersion": self.git_version}})
                if args[:2] == ("get", "--raw"):
                    return json.dumps({"resources": [{"name": "pods/eviction", "group": "policy",
                                                      "version": "v1", "kind": "Eviction"}]})
                if args[0] == "api-resources":
                    return "poddisruptionbudgets.policy\n"
                return ""

            def apply(self, _doc: dict) -> None:
                pass

            def run(self, *args: str, **_kw):
                return subprocess.CompletedProcess(list(args), 0, "", "")

        with tempfile.TemporaryDirectory(prefix="rk-r4-slot-") as td:
            pins = [g.pinned_kubectl_version(s) for s in g.SKEW_SLOTS.values()]
            for want in pins:
                gate = g.Gate(FakeK(want), Path(td), expected_version=want)  # type: ignore[arg-type]
                self.assertIn(want, gate.test_versions_and_discovery())
                self.assertEqual(gate.client_version, want)
                for other in pins:
                    if other == want:
                        continue
                    bad = g.Gate(FakeK(other), Path(td), expected_version=want)  # type: ignore[arg-type]
                    with self.assertRaises(g.GateError) as cm:
                        bad.test_versions_and_discovery()
                    self.assertIn(f"!= this skew slot's pinned {want}", str(cm.exception))

    def _main(self, argv: list[str], gate_cls: type, root: Path) -> tuple[int, dict, list[str]]:
        calls: list[str] = []
        report_out = root / "report.json"
        with mock.patch.object(g, "resolve_kubectl", side_effect=_fake_resolve(calls)), \
             mock.patch.object(g, "Cluster", PassCluster), \
             mock.patch.object(g, "Gate", gate_cls), \
             contextlib.redirect_stdout(io.StringIO()), \
             contextlib.redirect_stderr(io.StringIO()):
            rc = g.main(["--bin-dir", str(root), "--work-dir", str(root / "work"),
                         "--report-out", str(report_out), *argv])
        return rc, json.loads(report_out.read_text()), calls

    def test_main_runs_all_three_slots_and_counts_for_gate(self) -> None:
        with tempfile.TemporaryDirectory(prefix="rk-r4-all-") as td:
            gate_cls = _slot_gate()
            rc, rep, calls = self._main([], gate_cls, Path(td))
            self.assertEqual(rc, 0)
            self.assertEqual(calls, ["1.36", "1.37", "1.38"])
            self.assertEqual(rep["status"], "PASS")
            self.assertTrue(rep["counts_for_gate"], rep["signoff_blockers"])
            self.assertEqual([(r["slot"], r["role"], r["status"]) for r in rep["slots"]],
                             [("1.36", "n-1", "PASS"), ("1.37", "n", "PASS"), ("1.38", "n+1", "PASS")])
            pins = [g.pinned_kubectl_version(s) for s in ("1.36", "1.37", "1.38")]
            self.assertEqual([r["client_version"] for r in rep["slots"]], pins)
            # Each slot ran against its own pin, in its own fresh per-slot work dir.
            self.assertEqual([v for _w, v in gate_cls.seen], pins)
            self.assertEqual(len({w for w, _v in gate_cls.seen}), 3)

    def test_main_version_mismatch_never_counts_for_gate(self) -> None:
        with tempfile.TemporaryDirectory(prefix="rk-r4-mm-") as td:
            rc, rep, _ = self._main([], _slot_gate({g.pinned_kubectl_version("1.38"): "v1.37.3"}), Path(td))
            self.assertFalse(rep["counts_for_gate"])
            self.assertTrue(any("1.38" in b and "client version 'v1.37.3'" in b for b in rep["signoff_blockers"]))
            self.assertEqual(rc, 0)  # each slot's own Gate.step would FAIL first; sign-off is the backstop

    def test_main_missing_slot_never_counts_for_gate(self) -> None:
        with tempfile.TemporaryDirectory(prefix="rk-r4-sub-") as td:
            rc, rep, calls = self._main(["--slots", "1.36,1.37"], _slot_gate(), Path(td))
            self.assertEqual(calls, ["1.36", "1.37"])
            self.assertEqual(rep["status"], "PASS")
            self.assertFalse(rep["counts_for_gate"])
            self.assertIn("missing skew slot 1.38 (n+1)", rep["signoff_blockers"])
            self.assertEqual(rc, 0)

    def test_main_one_failed_slot_fails_run_and_signoff(self) -> None:
        def fail_137(gate) -> None:
            if gate.expected_version == g.pinned_kubectl_version("1.37"):
                raise g.GateError("drain broke on 1.37")

        with tempfile.TemporaryDirectory(prefix="rk-r4-f-") as td:
            rc, rep, calls = self._main([], _slot_gate(on_run=fail_137), Path(td))
            self.assertEqual(rc, 1)
            self.assertEqual(calls, ["1.36", "1.37", "1.38"])  # remaining slots still run
            self.assertEqual([r["status"] for r in rep["slots"]], ["PASS", "FAIL", "PASS"])
            self.assertEqual(rep["status"], "FAIL")
            self.assertFalse(rep["counts_for_gate"])
            self.assertIn("drain broke on 1.37", rep["error"])


# ---------------------------------------------------------------------------
# Astra R3 #4: no child process group can be orphaned by SIGTERM / SIGINT
# ---------------------------------------------------------------------------

_SPAWN_DRIVER = r'''
import contextlib, importlib.util, json, os, signal, subprocess, sys
from pathlib import Path

harness, mode, work = sys.argv[1], sys.argv[2], Path(sys.argv[3])
spec = importlib.util.spec_from_file_location("drain_gate_driver", harness)
g = importlib.util.module_from_spec(spec)
sys.modules["drain_gate_driver"] = g
spec.loader.exec_module(g)
g.SHIELD.install()
if mode == "unshielded-control":
    g.SHIELD.shielded = contextlib.nullcontext  # disable the fix: proves the test detects orphans
pids = []
real_popen = subprocess.Popen


class BoundaryPopen(real_popen):
    def __init__(self, *a, **kw):
        super().__init__(*a, **kw)
        pids.append(self.pid)
        if mode in ("spawn-boundary", "unshielded-control"):
            os.kill(os.getpid(), signal.SIGTERM)  # exactly at the spawn -> registration boundary


g.subprocess.Popen = BoundaryPopen
cluster = g.Cluster(Path("/nonexistent-bin"), Path("/bin/true"), work)
child = [sys.executable, "-c", "import time; time.sleep(300)"]
env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin")}
outcome = "not-interrupted"
try:
    if mode == "teardown":
        cluster._spawn("server", child, env)
        cluster._spawn("agent", child, env)
        real_stop = g.Proc.stop

        def stop_with_sigterm(self, *a, **kw):
            if self.name == "agent":
                os.kill(os.getpid(), signal.SIGTERM)  # mid-teardown, before anything is reaped
            return real_stop(self, *a, **kw)

        g.Proc.stop = stop_with_sigterm
        _errs, sig = cluster.stop()
        outcome = f"teardown-deferred-{sig}"
    else:
        cluster._spawn("server", child, env)
except g.Interrupted as e:
    outcome = f"interrupted-{e.signum}"
    cluster.stop()
print(json.dumps({"outcome": outcome, "pids": pids, "registered": len(cluster.procs)}), flush=True)
'''


def _pid_alive(pid: int) -> bool:
    try:
        with open(f"/proc/{pid}/stat", encoding="ascii") as f:
            state = f.read().rsplit(")", 1)[1].split()[0]
    except (FileNotFoundError, ProcessLookupError, IndexError):
        return False
    return state not in ("Z", "X")


class SpawnSignalShield(unittest.TestCase):
    def _drive(self, mode: str) -> dict:
        flags = ["-O"] * sys.flags.optimize + (["-B"] if sys.flags.dont_write_bytecode else [])
        with tempfile.TemporaryDirectory(prefix="rk-r4-spawn-") as td:
            driver = Path(td) / "driver.py"
            driver.write_text(_SPAWN_DRIVER)
            work = Path(td) / "work"
            work.mkdir(mode=0o700)
            r = subprocess.run([sys.executable, *flags, str(driver), str(HERE / "test_kubectl_drain_cordon.py"),
                                mode, str(work)], capture_output=True, text=True, timeout=120, check=False)
        self.assertEqual(r.returncode, 0, r.stderr)
        return json.loads(r.stdout.strip().splitlines()[-1])

    @unittest.skipUnless(sys.platform.startswith("linux"), "uses /proc")
    def test_sigterm_at_spawn_to_registration_boundary_leaves_zero_children(self) -> None:
        out = self._drive("spawn-boundary")
        self.assertEqual(out["outcome"], f"interrupted-{int(signal.SIGTERM)}")
        self.assertEqual(out["registered"], 1)  # registered BEFORE the deferred signal was raised
        self.assertEqual(len(out["pids"]), 1)
        survivors = [p for p in out["pids"] if _pid_alive(p)]
        self.assertEqual(survivors, [], "child process group orphaned by SIGTERM at the spawn boundary")

    @unittest.skipUnless(sys.platform.startswith("linux"), "uses /proc")
    def test_control_without_shield_orphans_the_child(self) -> None:
        """Negative control: with the shield disabled the very same SIGTERM orphans the
        child, so the test above is sensitive to the bug it guards against."""
        out = self._drive("unshielded-control")
        try:
            self.assertEqual(out["outcome"], f"interrupted-{int(signal.SIGTERM)}")
            self.assertEqual(out["registered"], 0)
            self.assertEqual([p for p in out["pids"] if _pid_alive(p)], out["pids"])
        finally:
            for p in out["pids"]:
                with contextlib.suppress(ProcessLookupError, PermissionError):
                    os.killpg(p, signal.SIGKILL)

    @unittest.skipUnless(sys.platform.startswith("linux"), "uses /proc")
    def test_sigterm_during_teardown_still_reaps_every_child(self) -> None:
        out = self._drive("teardown")
        self.assertEqual(out["outcome"], f"teardown-deferred-{int(signal.SIGTERM)}")
        self.assertEqual(out["registered"], 2)
        self.assertEqual(len(out["pids"]), 2)
        self.assertEqual([p for p in out["pids"] if _pid_alive(p)], [])

    def test_shield_defers_and_reraises_after_registration(self) -> None:
        shield = g.SignalShield()
        order: list[str] = []
        with self.assertRaises(g.Interrupted) as cm:
            with shield.shielded():
                shield.handler(signal.SIGTERM, None)
                order.append("spawned")
                with shield.shielded():  # nested (e.g. Cluster.stop inside teardown)
                    shield.handler(signal.SIGINT, None)
                order.append("registered")
        self.assertEqual(order, ["spawned", "registered"])
        self.assertEqual(cm.exception.signum, signal.SIGTERM)  # first signal wins
        self.assertIsNone(shield.pending)
        with self.assertRaises(g.Interrupted):
            shield.handler(signal.SIGTERM, None)  # unshielded: raises immediately


# ---------------------------------------------------------------------------
# Astra R3 #5: work-dir confinement does not depend on a replaceable pathname
# ---------------------------------------------------------------------------


class WorkDirConfinement(unittest.TestCase):
    def test_rejects_group_or_world_writable_non_sticky_ancestor(self) -> None:
        with tempfile.TemporaryDirectory(prefix="rk-r4-ww-") as td:
            root = Path(td)
            ww = root / "shared"
            ww.mkdir()
            os.chmod(ww, 0o777)
            with self.assertRaises(g.GateError) as cm:
                g.create_run_dir(str(ww / "base"))
            self.assertIn("untrusted directory", str(cm.exception))
            self.assertIn("0777", str(cm.exception))
            self.assertFalse((ww / "base").exists())  # nothing created below the untrusted parent
            (ww / "pre").mkdir(mode=0o700)
            with self.assertRaises(g.GateError):
                g.create_run_dir(str(ww / "pre"))

            gw = root / "group"
            gw.mkdir()
            os.chmod(gw, 0o770)
            with self.assertRaises(g.GateError) as cm:
                g.create_run_dir(str(gw / "base"))
            self.assertIn("0770", str(cm.exception))

            # The --work-dir itself being world-writable is rejected too.
            wb = root / "wb"
            wb.mkdir()
            os.chmod(wb, 0o777)
            with self.assertRaises(g.GateError):
                g.create_run_dir(str(wb))

            # Sticky + world-writable (/tmp-style) is trusted: others cannot rename our entries.
            sticky = root / "sticky"
            sticky.mkdir()
            os.chmod(sticky, 0o1777)
            d, _ = g.create_run_dir(str(sticky / "base"))
            self.assertEqual(stat.S_IMODE(os.lstat(d.path).st_mode), 0o700)
            d.close()
            d.parent.close()

            # main() fails closed with a FAIL report, never touching the untrusted tree.
            report_out = root / "report.json"
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                rc = g.main(["--bin-dir", str(root), "--work-dir", str(ww / "base"), "--report-out", str(report_out)])
            self.assertEqual(rc, 1)
            rep = json.loads(report_out.read_text())
            self.assertEqual(rep["status"], "FAIL")
            self.assertIn("untrusted directory", rep["error"])
            self.assertFalse((ww / "base").exists())

    @unittest.skipIf(os.getuid() == 0, "root trusts every owner")
    def test_rejects_directory_owned_by_another_user(self) -> None:
        with tempfile.TemporaryDirectory(prefix="rk-r4-owner-") as td:
            other = os.getuid() + 4242
            with mock.patch.object(g.os, "getuid", return_value=other):
                with self.assertRaises(g.GateError) as cm:
                    g.create_run_dir(str(Path(td) / "base"))
            self.assertIn("owned by uid", str(cm.exception))
            self.assertIn(f"need uid {other} or root", str(cm.exception))

    def test_rejects_symlink_work_dir(self) -> None:
        with tempfile.TemporaryDirectory(prefix="rk-r4-sym-") as td:
            real = Path(td) / "real"
            real.mkdir(mode=0o700)
            link = Path(td) / "link"
            link.symlink_to(real)
            with self.assertRaises(g.GateError):
                g.create_run_dir(str(link))
            self.assertEqual(list(real.iterdir()), [])

    def _swap(self, run_dir: Path, *, symlink: bool = False) -> tuple[Path, Path]:
        moved = run_dir.with_name(run_dir.name + ".moved")
        os.rename(run_dir, moved)
        attacker = run_dir.with_name(run_dir.name + ".attacker")
        attacker.mkdir(mode=0o700)
        (attacker / "attacker-file").write_text("planted")
        if symlink:
            run_dir.symlink_to(attacker)
        else:
            os.rename(attacker, run_dir)
            attacker = run_dir
        return moved, attacker

    def test_post_setup_directory_swap_is_detected_and_writes_stay_pinned(self) -> None:
        for symlink in (False, True):
            with self.subTest(symlink=symlink), tempfile.TemporaryDirectory(prefix="rk-r4-swap-") as td:
                run_wd, _ = g.create_run_dir(str(Path(td) / "work"))
                run_wd.verify()
                src = Path(td) / "kubectl-src"
                payload = b"#!/bin/sh\necho staged\n"
                src.write_bytes(payload)
                os.chmod(src, 0o755)
                want = hashlib.sha256(payload).hexdigest()
                with mock.patch.object(g, "expected_kubectl_sha256", return_value=want):
                    staged, _ = g.resolve_kubectl(str(src), slot="1.37", stage_dir=run_wd)
                cluster = g.Cluster(Path("/nonexistent"), staged, run_wd,
                                    kubectl_identity=run_wd.entry_identity("kubectl"))
                k = g.Kubectl(staged, run_wd.path / "kc", run_wd.path, guard=cluster.kubectl_guard)
                self.assertEqual(k.argv("version")[0], str(staged))  # intact: allowed

                orig = run_wd.path
                moved, attacker = self._swap(orig, symlink=symlink)

                with self.assertRaises(g.GateError) as cm:
                    run_wd.verify()
                self.assertIn("replaced after setup", str(cm.exception))
                # Credential writes + staging go through the pinned FD: they land in the
                # ORIGINAL (moved) directory, never in the attacker's replacement.
                run_wd.write_new("bootstrap.kubeconfig", b"token: secret\n")
                self.assertEqual((moved / "bootstrap.kubeconfig").read_text(), "token: secret\n")
                self.assertFalse((attacker / "bootstrap.kubeconfig").exists())
                self.assertTrue((moved / "kubectl").is_file())
                self.assertFalse((attacker / "kubectl").exists())
                # Staged kubectl execution and child spawns refuse the swapped pathname.
                with self.assertRaises(g.GateError):
                    k.argv("version")
                with self.assertRaises(g.GateError):
                    cluster._spawn("server", [sys.executable, "-c", "pass"], {})
                self.assertEqual(cluster.procs, [])
                # Cleanup refuses to remove the replacement.
                with self.assertRaises(g.GateError) as cm:
                    run_wd.remove_tree()
                self.assertIn("refusing to remove", str(cm.exception))
                self.assertEqual((attacker / "attacker-file").read_text(), "planted")
                self.assertTrue(moved.is_dir())
                run_wd.close()
                run_wd.parent.close()

    def test_staged_kubectl_swap_is_detected(self) -> None:
        with tempfile.TemporaryDirectory(prefix="rk-r4-kswap-") as td:
            run_wd, _ = g.create_run_dir(str(Path(td) / "work"))
            src = Path(td) / "kubectl-src"
            src.write_bytes(b"#!/bin/sh\nexit 0\n")
            os.chmod(src, 0o755)
            with mock.patch.object(g, "expected_kubectl_sha256",
                                   return_value=hashlib.sha256(src.read_bytes()).hexdigest()):
                staged, _ = g.resolve_kubectl(str(src), slot="1.36", stage_dir=run_wd)
            self.assertEqual(stat.S_IMODE(os.lstat(staged).st_mode), 0o500)
            cluster = g.Cluster(Path("/nonexistent"), staged, run_wd, kubectl_identity=run_wd.entry_identity("kubectl"))
            cluster.kubectl_guard()
            # Move the original aside instead of unlinking it: a freed inode can be handed
            # straight back to the replacement (seen on a GitHub runner), and an identical
            # (dev, ino) is not a detectable swap.
            os.rename(staged, staged.with_name(staged.name + ".orig"))
            staged.write_bytes(b"#!/bin/sh\necho evil\n")
            os.chmod(staged, 0o500)
            with self.assertRaises(g.GateError) as cm:
                cluster.kubectl_guard()
            self.assertIn("replaced", str(cm.exception))
            run_wd.close()
            run_wd.parent.close()

    def test_main_refuses_to_clean_up_a_swapped_run_dir(self) -> None:
        swapped: dict[str, Path] = {}

        def swap_run_dir(gate) -> None:
            run_dir = gate.work.path.parent
            swapped["moved"], swapped["attacker"] = self._swap(run_dir)

        with tempfile.TemporaryDirectory(prefix="rk-r4-mswap-") as td:
            root = Path(td)
            report_out = root / "report.json"
            try:
                with mock.patch.object(g, "resolve_kubectl", side_effect=_fake_resolve([])), \
                     mock.patch.object(g, "Cluster", PassCluster), \
                     mock.patch.object(g, "Gate", _slot_gate(on_run=swap_run_dir)), \
                     contextlib.redirect_stdout(io.StringIO()), \
                     contextlib.redirect_stderr(io.StringIO()):
                    rc = g.main(["--bin-dir", str(root), "--slot", "1.37", "--report-out", str(report_out)])
                self.assertEqual(rc, 1)
                rep = json.loads(report_out.read_text())
                self.assertEqual(rep["status"], "FAIL")
                self.assertTrue(any("refusing to remove" in e for e in rep["teardown_errors"]), rep)
                self.assertEqual((swapped["attacker"] / "attacker-file").read_text(), "planted")
                # summary.json went through the pinned FD into the ORIGINAL directory.
                self.assertEqual(json.loads((swapped["moved"] / "summary.json").read_text())["status"], "FAIL")
                self.assertFalse((swapped["attacker"] / "summary.json").exists())
            finally:
                for p in swapped.values():
                    g.shutil.rmtree(p, ignore_errors=True)


# ---------------------------------------------------------------------------
# Astra R3 #6: --report-out is published once, after every cleanup / teardown check
# ---------------------------------------------------------------------------


class ReportPublishedOnce(unittest.TestCase):
    def _main(self, root: Path, argv: list[str], *patches) -> tuple[int, str]:
        out_buf = io.StringIO()
        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.object(g, "resolve_kubectl", side_effect=_fake_resolve([])))
            stack.enter_context(mock.patch.object(g, "Cluster", PassCluster))
            stack.enter_context(mock.patch.object(g, "Gate", _slot_gate()))
            for p in patches:
                stack.enter_context(p)
            stack.enter_context(contextlib.redirect_stdout(out_buf))
            stack.enter_context(contextlib.redirect_stderr(io.StringIO()))
            rc = g.main(["--bin-dir", str(root), *argv])
        return rc, out_buf.getvalue()

    def test_cleanup_failure_publishes_fail_once_after_cleanup_with_exit_1(self) -> None:
        events: list[str] = []
        retained: list[Path] = []
        with tempfile.TemporaryDirectory(prefix="rk-r4-once-") as td:
            root = Path(td)
            report_out = root / "report.json"

            def failing_rmtree(path, *a, **kw):
                events.append("cleanup")
                # No verdict may be visible before cleanup has finished.
                if report_out.exists():
                    raise AssertionError("--report-out published before work-dir cleanup")
                raise PermissionError("permission denied")

            def on_publish(rep: dict) -> None:
                events.append("publish")
                retained.append(Path(rep["work_dir"]))
                # summary.json is already final when the report is published.
                summary = json.loads((Path(rep["work_dir"]) / "summary.json").read_text())
                self.assertEqual(summary["status"], "FAIL")

            try:
                with _count_report_publications(report_out, on_publish) as pubs:
                    rc, out = self._main(root, ["--report-out", str(report_out)],
                                         mock.patch.object(g.shutil, "rmtree", side_effect=failing_rmtree))
                self.assertEqual(rc, 1)
                self.assertEqual(events, ["cleanup", "publish"])
                self.assertEqual(len(pubs), 1)
                rep = json.loads(report_out.read_text())
                self.assertEqual(rep, pubs[0])
                self.assertEqual(rep["status"], "FAIL")
                self.assertFalse(rep["counts_for_gate"])
                self.assertTrue(any("failed removing work dir" in e for e in rep["teardown_errors"]))
                self.assertNotIn(f"PASS {g.GATE}", out)
                # No stray staged temp files next to the report.
                self.assertEqual(sorted(p.name for p in root.iterdir()), ["report.json"])
            finally:
                for p in retained:
                    g.shutil.rmtree(p, ignore_errors=True)

    def test_pass_published_once_after_successful_cleanup(self) -> None:
        with tempfile.TemporaryDirectory(prefix="rk-r4-pass-") as td:
            root = Path(td)
            report_out = root / "report.json"
            removed: list[str] = []
            real_rmtree = g.shutil.rmtree

            def recording_rmtree(path, *a, **kw):
                removed.append(os.fspath(path))
                return real_rmtree(path, *a, **kw)

            with _count_report_publications(report_out) as pubs:
                rc, out = self._main(root, ["--report-out", str(report_out)],
                                     mock.patch.object(g.shutil, "rmtree", side_effect=recording_rmtree))
            self.assertEqual(rc, 0)
            self.assertEqual(len(pubs), 1)
            self.assertEqual(len(removed), 1)
            self.assertEqual(pubs[0]["status"], "PASS")
            self.assertTrue(pubs[0]["counts_for_gate"])
            self.assertFalse(Path(pubs[0]["work_dir"]).exists())
            self.assertIn(f"PASS {g.GATE}", out)

    def test_signal_at_commit_point_vetoes_pass(self) -> None:
        real_commit = g.StagedReport.commit

        def commit_after_sigterm(self, may_commit=None):
            if json.loads(self.text)["status"] == "PASS":
                os.kill(os.getpid(), signal.SIGTERM)  # deferred by the teardown shield
            return real_commit(self, may_commit)

        with tempfile.TemporaryDirectory(prefix="rk-r4-veto-") as td:
            root = Path(td)
            report_out = root / "report.json"
            with _count_report_publications(report_out) as pubs:
                rc, out = self._main(root, ["--work-dir", str(root / "work"), "--report-out", str(report_out)],
                                     mock.patch.object(g.StagedReport, "commit", commit_after_sigterm))
            self.assertEqual(rc, 128 + signal.SIGTERM)
            self.assertEqual([p["status"] for p in pubs], ["FAIL"])
            self.assertTrue(pubs[0]["cancelled"])
            self.assertNotIn(f"PASS {g.GATE}", out)
            summary = json.loads((Path(pubs[0]["work_dir"]) / "summary.json").read_text())
            self.assertEqual(summary["status"], "FAIL")

    def test_signal_after_publication_keeps_verdict_and_exit_consistent(self) -> None:
        with tempfile.TemporaryDirectory(prefix="rk-r4-late-") as td:
            root = Path(td)
            report_out = root / "report.json"
            with _count_report_publications(report_out,
                                            lambda _rep: os.kill(os.getpid(), signal.SIGTERM)) as pubs:
                rc, out = self._main(root, ["--report-out", str(report_out)])
            self.assertEqual([p["status"] for p in pubs], ["PASS"])
            self.assertEqual(rc, 0)  # exit status matches the published verdict
            self.assertIn("arrived after --report-out was published", out)

    def test_report_rename_eio_with_default_cleanup_fails_and_exits_nonzero(self) -> None:
        """Astra R4 P1 #1: with --report-out and default cleanup (work dir already removed),
        an EIO from the final os.replace() MUST NOT print PASS / exit 0; the verdict is
        recomputed as FAIL, counts_for_gate=false, and no PASS report exists."""
        real_replace = os.replace
        attempts: list[str] = []

        with tempfile.TemporaryDirectory(prefix="rk-r5-eio-") as td:
            root = Path(td)
            report_out = root / "report.json"

            def eio_replace(src, dst, *a, **kw):
                if os.fspath(dst) in (report_out.name, os.fspath(report_out)):
                    attempts.append(os.fspath(src))
                    raise OSError(errno.EIO, "Input/output error")
                return real_replace(src, dst, *a, **kw)

            removed: list[str] = []
            real_rmtree = g.shutil.rmtree

            def recording_rmtree(path, *a, **kw):
                removed.append(os.fspath(path))
                return real_rmtree(path, *a, **kw)

            rc, out = self._main(root, ["--report-out", str(report_out)],
                                 mock.patch.object(g.os, "replace", side_effect=eio_replace),
                                 mock.patch.object(g.shutil, "rmtree", side_effect=recording_rmtree))
            self.assertEqual(len(attempts), 1)
            self.assertEqual(len(removed), 1)  # default cleanup ran: work dir is gone
            self.assertFalse(Path(removed[0]).exists())
            self.assertNotEqual(rc, 0)
            self.assertNotIn(f"PASS {g.GATE}", out)
            self.assertNotIn("counts for gate sign-off", out)
            self.assertIn(f"FAIL {g.GATE}: status=FAIL, counts_for_gate=false", out)
            self.assertIn("failed writing --report-out", out)
            self.assertIn("NOT published", out)
            self.assertFalse(report_out.exists())
            self.assertEqual(sorted(p.name for p in root.iterdir()), [])  # no staged temp left

    def test_real_sigterm_during_destination_stat_vetoes_pass(self) -> None:
        """Astra R4 P1 #2: a real SIGTERM delivered during the destination stat inside
        StagedReport.commit() (i.e. before os.replace) MUST veto the PASS publication:
        exit 128+SIGTERM, published report FAIL / cancelled=true / counts_for_gate=false."""
        real_stat = os.stat
        fired: list[bool] = []

        with tempfile.TemporaryDirectory(prefix="rk-r5-stat-") as td:
            root = Path(td)
            report_out = root / "report.json"

            def sigterm_stat(path, *a, **kw):
                if not fired and kw.get("dir_fd") is not None and os.fspath(path) == report_out.name:
                    os.kill(os.getpid(), signal.SIGTERM)
                    # Delivered for real, but held pending by the commit's signal mask.
                    fired.append(signal.SIGTERM in signal.sigpending())
                return real_stat(path, *a, **kw)

            with _count_report_publications(report_out) as pubs:
                rc, out = self._main(root, ["--work-dir", str(root / "work"), "--report-out", str(report_out)],
                                     mock.patch.object(g.os, "stat", side_effect=sigterm_stat))
            self.assertEqual(len(fired), 1)
            self.assertEqual([p["status"] for p in pubs], ["FAIL"])
            self.assertEqual(rc, 128 + signal.SIGTERM)
            self.assertEqual(fired, [True])
            rep = json.loads(report_out.read_text())
            self.assertEqual(rep["status"], "FAIL")
            self.assertTrue(rep["cancelled"])
            self.assertFalse(rep["counts_for_gate"])
            self.assertEqual(rep["aborted_signal"], signal.SIGTERM)
            self.assertNotIn(f"PASS {g.GATE}", out)
            self.assertIn("counts_for_gate=false", out)
            self.assertNotIn(signal.SIGTERM, signal.sigpending())  # mask restored, nothing left over
            summary = json.loads((Path(rep["work_dir"]) / "summary.json").read_text())
            self.assertEqual(summary["status"], "FAIL")

    def test_staging_uses_full_write_loop_and_fsync(self) -> None:
        real_write = os.write
        fsyncs: list[int] = []
        real_fsync = os.fsync

        def short_write(fd, data):
            return real_write(fd, bytes(data[:3]))

        def recording_fsync(fd):
            fsyncs.append(fd)
            return real_fsync(fd)

        with tempfile.TemporaryDirectory(prefix="rk-r4-short-") as td:
            dest = Path(td) / "r.json"
            text = json.dumps({"status": "PASS", "pad": "x" * 1000})
            with mock.patch.object(g.os, "write", side_effect=short_write), \
                 mock.patch.object(g.os, "fsync", side_effect=recording_fsync):
                staged = g.stage_report(dest, text)
                self.assertFalse(dest.exists())  # staged, not published
                self.assertTrue(staged.commit())
            self.assertEqual(dest.read_text(), text)
            self.assertGreaterEqual(len(fsyncs), 2)  # file + directory
            self.assertEqual(stat.S_IMODE(os.lstat(dest).st_mode), 0o600)
            self.assertEqual(sorted(p.name for p in Path(td).iterdir()), ["r.json"])
            # A vetoed commit publishes nothing and leaves no temp file behind.
            dest2 = Path(td) / "r2.json"
            self.assertFalse(g.stage_report(dest2, text).commit(may_commit=lambda: False))
            self.assertFalse(dest2.exists())
            self.assertEqual(sorted(p.name for p in Path(td).iterdir()), ["r.json"])


if __name__ == "__main__":
    unittest.main()
