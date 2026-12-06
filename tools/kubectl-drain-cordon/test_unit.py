#!/usr/bin/env python3
"""Offline unit tests for the `test-kubectl-drain-cordon` gate harness
(`test_kubectl_drain_cordon.py`): argv construction, bootstrap tokens,
Node / Pod / PDB predicates, kubectl output parsers and the manifests.

Run (also under `PYTHONOPTIMIZE=1`; the harness never relies on `assert`):
    python3 -m unittest -v tools/kubectl-drain-cordon/test_unit.py
"""

from __future__ import annotations

import importlib.util
import itertools
import socket
import sys
import unittest
from pathlib import Path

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
            "Warning: deleting Pods with local storage: drain-gate/web-1, drain-gate/web-2; "
            "ignoring DaemonSet-managed Pods: drain-gate/node-agent-x\n"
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
        self.assertEqual(p["warnings"][g.LOCAL_STORAGE_WARNING], ["drain-gate/web-1", "drain-gate/web-2"])
        self.assertEqual(len(p["retries"]), 2)
        self.assertEqual(p["retries"][0], ("drain-gate/web-1", g.PDB_VIOLATION))
        self.assertEqual(p["deleting"], [])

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

    def test_consistently(self) -> None:
        g.consistently("ok", lambda: True, duration=0.05, interval=0.01)
        with self.assertRaises(g.GateError):
            g.consistently("bad", lambda: False, duration=1, interval=0)


if __name__ == "__main__":
    unittest.main()
