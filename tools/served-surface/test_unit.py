#!/usr/bin/env python3
"""Unit tests of the served-surface model (`surface.py`) and of the committed
fixture (`surface.json`); no server, no kubectl. Run by `scripts/ci-tier1.sh`.

    python3 -m unittest -v tools/served-surface/test_unit.py
"""

from __future__ import annotations

import copy
import json
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import surface  # noqa: E402

FIXTURE = json.loads((HERE / "surface.json").read_text())
STATUSES = surface.graph_statuses()


class FixtureTest(unittest.TestCase):
    """The committed fixture against the live build graph."""

    def test_upstream_is_the_pinned_release_and_complete(self):
        up = FIXTURE["upstream"]
        self.assertEqual(up["kubernetesVersion"], "v1.37.3")
        self.assertEqual(up["recordedFrom"]["binary"], "kube-apiserver")
        self.assertEqual(len(up["recordedFrom"]["sha256"]), 64)
        self.assertEqual(len(up["resources"]), 23)
        self.assertEqual(len(list(surface.resource_keys(up))), 121)
        gvs = set(up["coreVersions"]) | {f"{g['name']}/{v}" for g in up["groups"] for v in g["versions"]}
        self.assertEqual(gvs, set(up["resources"]))

    def test_every_resource_has_an_owner_in_the_build_graph(self):
        for key in surface.resource_keys(FIXTURE["upstream"]):
            node = surface.owner_of(FIXTURE, key)
            self.assertIsNotNone(node, key)
            self.assertIn(node, STATUSES, f"{key}: owner {node}")
        # No owner rule for a group-version or resource upstream does not serve.
        for gv, rules in FIXTURE["owners"].items():
            self.assertIn(gv, FIXTURE["upstream"]["resources"])
            for rule in rules:
                if rule != "*" and not rule.endswith("/*"):
                    self.assertIn(rule, FIXTURE["upstream"]["resources"][gv], f"{gv}: {rule}")

    def test_fixture_is_canonical_and_has_no_ledger(self):
        self.assertEqual((HERE / "surface.json").read_text(), surface.dump(FIXTURE))
        self.assertEqual(sorted(FIXTURE), ["addons", "missing", "owners", "upstream"])
        self.assertEqual(surface.missing_problems(FIXTURE), [])
        self.assertEqual(surface.addon_problems(FIXTURE), [])

    def test_the_builtin_metrics_api_is_the_only_addon(self):
        # Default on (`--no-metrics-api` turns it off); upstream and K3s serve
        # it via an aggregated metrics-server, so it is no upstream resource.
        self.assertEqual(list(FIXTURE["addons"]), ["metrics.k8s.io/v1beta1"])
        addon = FIXTURE["addons"]["metrics.k8s.io/v1beta1"]
        self.assertIn("metrics-server", addon["reason"])
        self.assertEqual(sorted(addon["resources"]), ["nodes", "pods"])
        self.assertEqual(addon["resources"]["nodes"]["kind"], "NodeMetrics")
        self.assertFalse(addon["resources"]["nodes"]["namespaced"])
        self.assertTrue(addon["resources"]["pods"]["namespaced"])
        # Served as recorded (the release default) the fixture passes too.
        served = surface.expected_surface(FIXTURE)
        served["resources"]["metrics.k8s.io/v1beta1"] = copy.deepcopy(addon["resources"])
        served["groups"].append({"name": "metrics.k8s.io", "versions": ["v1beta1"], "preferredVersion": "v1beta1"})
        failures, report = surface.compare(FIXTURE, served, STATUSES)
        self.assertEqual(failures, [])
        self.assertEqual(report["addons"], {"metrics.k8s.io/v1beta1": "served"})

    def test_the_served_baseline_passes_against_the_live_graph(self):
        failures, report = surface.compare(FIXTURE, surface.expected_surface(FIXTURE), STATUSES)
        self.assertEqual(failures, [])
        self.assertEqual(len(report["served"]) + len(report["missing"]), 121)
        self.assertEqual(len(report["missing"]), len(FIXTURE["missing"]))
        self.assertEqual(sum(report["missingByOwner"].values()), len(FIXTURE["missing"]))
        # The graph, not the fixture, says who is done: no missing resource
        # belongs to a done node.
        for entry in report["missing"]:
            self.assertNotEqual(entry["status"], "done", entry)

    def test_pods_log_belongs_to_the_node_proxy_node(self):
        # `docs/build-graph/graph.yaml` lists `pods/log` among the deliverables
        # of `rk-apiserver-node-proxy` (the krew-plugin test only uses it).
        self.assertEqual(surface.owner_of(FIXTURE, "v1/pods/log"), "rk-apiserver-node-proxy")
        self.assertEqual(surface.owner_of(FIXTURE, "v1/pods/exec"), "rk-apiserver-node-proxy")


def res(kind: str, namespaced: bool = True, **extra) -> dict:
    out = {"kind": kind, "namespaced": namespaced, "singularName": kind.lower(), "verbs": ["get", "list"]}
    out.update(extra)
    return out


def synthetic() -> tuple[dict, dict]:
    """A small fixture + graph independent of the committed ones, so a rule is
    tested with exactly the owner status it needs:

    * `core` is done and serves `v1` and `apps/v1`;
    * `workloads` was REOPENED (`todo`) but `batch/v1/jobs` is in the served
      baseline;
    * `logs` and `rest` are unfinished and own the two `missing` resources.
    """
    fixture = {
        "upstream": {
            "kubernetesVersion": "v9.9.9",
            "coreVersions": ["v1"],
            "groups": [
                {"name": "apps", "versions": ["v1"], "preferredVersion": "v1"},
                {"name": "batch", "versions": ["v1"], "preferredVersion": "v1"},
                {"name": "rest.example", "versions": ["v1"], "preferredVersion": "v1"},
            ],
            "resources": {
                "v1": {
                    "pods": res("Pod", shortNames=["po"], categories=["all"]),
                    "pods/log": res("Pod", singularName=""),
                    "pods/status": res("Pod", singularName=""),
                },
                "apps/v1": {
                    "deployments": res("Deployment"),
                    "deployments/scale": res("Scale", singularName="", group="autoscaling", version="v1"),
                },
                "batch/v1": {"cronjobs": res("CronJob"), "jobs": res("Job"), "jobs/status": res("Job", singularName="")},
                "rest.example/v1": {"things": res("Thing", False)},
            },
        },
        "owners": {
            "v1": {"*": "core", "pods/log": "logs"},
            "apps/v1": {"*": "core"},
            "batch/v1": {"jobs": "workloads", "cronjobs": "rest"},
            "rest.example/v1": {"*": "rest"},
        },
        "missing": ["batch/v1/cronjobs", "rest.example/v1/things", "v1/pods/log"],
    }
    statuses = {"core": "done", "workloads": "todo", "logs": "in-progress", "rest": "todo"}
    return fixture, statuses


class CompareTest(unittest.TestCase):
    def setUp(self):
        self.fixture, self.statuses = synthetic()
        self.served = surface.expected_surface(self.fixture)

    def failures(self, statuses=None):
        return surface.compare(self.fixture, self.served, statuses or self.statuses)[0]

    def test_the_synthetic_baseline_passes(self):
        failures, report = surface.compare(self.fixture, self.served, self.statuses)
        self.assertEqual(failures, [])
        self.assertEqual(len(report["served"]), 6)
        self.assertEqual(report["missingByOwner"], {"logs": 1, "rest": 2})
        self.assertEqual([g["name"] for g in self.served["groups"]], ["apps", "batch"])

    def test_a_baseline_resource_stays_served_whatever_its_owner_status(self):
        # (a) `workloads` is reopened: its served resource may still not vanish.
        del self.served["resources"]["batch/v1"]["jobs"]
        self.assertEqual(self.failures(), ["batch/v1/jobs: in the served baseline (owner workloads, todo) but NOT served"])
        del self.served["resources"]["v1"]["pods/status"]
        self.assertIn("v1/pods/status: in the served baseline (owner core, done) but NOT served", self.failures())

    def test_an_unserved_resource_passes_only_while_its_owner_is_not_done(self):
        # (b) the graph marks `logs` done although `pods/log` is not served.
        done = dict(self.statuses, logs="done")
        self.assertEqual(self.failures(done), ["v1/pods/log: owned by done node logs but NOT served"])
        self.assertEqual(self.failures(dict(self.statuses, logs="blocked")), [])

    def test_a_served_resource_listed_as_missing_fails(self):
        # (c) the change that starts serving a resource updates the fixture.
        self.served["resources"]["batch/v1"]["cronjobs"] = dict(self.fixture["upstream"]["resources"]["batch/v1"]["cronjobs"])
        got = self.failures()
        self.assertEqual(len(got), 1, got)
        self.assertTrue(got[0].startswith("batch/v1/cronjobs: served but listed in `missing` (owner rest): delete its line"), got)
        # ... and one deleted line is the whole fixture change.
        self.fixture["missing"].remove("batch/v1/cronjobs")
        self.assertEqual(self.failures(), [])

    def test_the_missing_list_is_not_a_ledger(self):
        # (d) it cannot carry notes, unknown names, or disorder.
        self.fixture["missing"] = ["v1/pods/log", "batch/v1/cronjobs", "rest.example/v1/things"]
        self.assertIn("fixture: `missing` must be sorted and free of duplicates", self.failures())
        self.fixture["missing"] = ["batch/v1/cronjobs", "batch/v1/nope", "rest.example/v1/things", "v1/pods/log"]
        self.assertEqual(self.failures(), ["batch/v1/nope: listed in `missing` but not an upstream resource"])
        self.fixture["missing"].remove("batch/v1/nope")
        self.fixture["reopen"] = {}
        self.assertEqual(self.failures(), ["fixture: the `reopen` ledger is gone; list unserved resources in `missing`"])

    def test_every_compared_field_is_checked(self):
        pods = self.served["resources"]["v1"]["pods"]
        for field, value in (
            ("kind", "Pood"),
            ("namespaced", False),
            ("singularName", "pood"),
            ("verbs", ["get"]),
            ("shortNames", ["p"]),
            ("categories", []),
        ):
            saved = copy.deepcopy(pods)
            pods[field] = value
            got = self.failures()
            self.assertEqual(len(got), 1, got)
            self.assertTrue(got[0].startswith(f"v1/pods: {field} differs from upstream (owner core)"), got)
            pods.clear()
            pods.update(saved)
        scale = self.served["resources"]["apps/v1"]["deployments/scale"]
        scale["version"] = "v2"
        self.assertTrue(self.failures()[0].startswith("apps/v1/deployments/scale: version differs"))

    def test_nothing_outside_upstream_is_served(self):
        self.served["resources"]["v1"]["widgets"] = {}
        self.assertEqual(self.failures(), ["v1/widgets: served but not part of the upstream v9.9.9 surface"])

    def test_an_addon_may_be_absent_or_served_exactly_as_recorded(self):
        addon_rs = {"nodes": res("NodeMetrics", False, singularName=""), "pods": res("PodMetrics", singularName="")}
        self.fixture["addons"] = {
            "metrics.example/v1beta1": {"reason": "built-in add-on", "preferredVersion": "v1beta1", "resources": addon_rs}
        }
        # Absent (turned off): passes.
        failures, report = surface.compare(self.fixture, self.served, self.statuses)
        self.assertEqual(failures, [])
        self.assertEqual(report["addons"], {"metrics.example/v1beta1": "absent"})
        # Served as recorded, with its group: passes.
        self.served["resources"]["metrics.example/v1beta1"] = copy.deepcopy(addon_rs)
        self.served["groups"].append({"name": "metrics.example", "versions": ["v1beta1"], "preferredVersion": "v1beta1"})
        self.assertEqual(self.failures(), [])
        # Its group missing from /apis fails.
        groups = self.served["groups"]
        self.served["groups"] = [g for g in groups if g["name"] != "metrics.example"]
        self.assertTrue(any(f.startswith("/apis groups:") for f in self.failures()))
        self.served["groups"] = groups
        # A different shape, an extra or a dropped resource fails.
        self.served["resources"]["metrics.example/v1beta1"]["pods"]["verbs"] = ["get", "list", "watch"]
        self.assertEqual(len(self.failures()), 1)
        self.assertTrue(self.failures()[0].startswith("metrics.example/v1beta1/pods: verbs differs from the"))
        self.served["resources"]["metrics.example/v1beta1"]["pods"] = copy.deepcopy(addon_rs["pods"])
        self.served["resources"]["metrics.example/v1beta1"]["widgets"] = res("Widget")
        self.assertEqual(self.failures(), ["metrics.example/v1beta1/widgets: served but not a resource of the metrics.example/v1beta1 add-on"])
        del self.served["resources"]["metrics.example/v1beta1"]["widgets"]
        del self.served["resources"]["metrics.example/v1beta1"]["nodes"]
        self.assertEqual(self.failures(), ["metrics.example/v1beta1/nodes: the metrics.example/v1beta1 add-on is served without it"])

    def test_an_addon_needs_a_reason_and_never_shadows_upstream(self):
        self.fixture["addons"] = {
            "metrics.example/v1beta1": {"reason": " ", "preferredVersion": "v1beta1", "resources": {"x": res("X")}},
            "batch/v2": {"reason": "r", "preferredVersion": "v2", "resources": {"x": res("X")}},
            "v2": {"reason": "r", "preferredVersion": "v2", "resources": {"x": res("X")}},
        }
        self.assertEqual(
            surface.addon_problems(self.fixture),
            [
                "addon metrics.example/v1beta1: needs a non-empty `reason`",
                "addon batch/v2: overlaps the upstream surface",
                "addon v2: a core (legacy) group-version cannot be an add-on",
            ],
        )

    def test_group_and_version_lists_follow_the_resources(self):
        self.served["groups"] = [g for g in self.served["groups"] if g["name"] != "batch"]
        self.assertTrue(any(f.startswith("/apis groups:") for f in self.failures()))
        # A group whose every resource is missing is not served at all.
        self.setUp()
        self.served["groups"].append({"name": "rest.example", "versions": ["v1"], "preferredVersion": "v1"})
        self.assertTrue(any(f.startswith("/apis groups:") for f in self.failures()))

    def test_unknown_owner_or_missing_rule_fails(self):
        del self.fixture["owners"]["apps/v1"]
        self.assertIn("apps/v1/deployments: no owner rule in the fixture", self.failures())
        self.setUp()
        self.fixture["owners"]["apps/v1"]["*"] = "ghost"
        self.assertIn("apps/v1/deployments: owner 'ghost' is not a node of the build graph", self.failures())

    def test_owner_rules_and_discovery_normalization(self):
        rules = {"*": "core", "pods/log": "logs", "pods/*": "streams", "jobs": "workloads"}
        self.assertEqual(surface.owner_rule(rules, "pods"), "core")
        self.assertEqual(surface.owner_rule(rules, "pods/log"), "logs")
        self.assertEqual(surface.owner_rule(rules, "pods/exec"), "streams")
        self.assertEqual(surface.owner_rule(rules, "jobs/status"), "workloads")
        self.assertIsNone(surface.owner_rule({}, "pods"))
        doc = {
            "groupVersion": "apps/v1",
            "resources": [
                {"name": "deployments", "kind": "Deployment", "namespaced": True, "singularName": "deployment",
                 "verbs": ["watch", "get"], "shortNames": ["deploy"], "categories": ["all"], "storageVersionHash": "x"},
                {"name": "deployments/scale", "kind": "Scale", "namespaced": True, "singularName": "",
                 "verbs": ["get"], "group": "autoscaling", "version": "v1"},
            ],
        }
        got = surface.normalize_discovery("v1.37.3", [], [{"name": "apps", "versions": ["v1"], "preferredVersion": "v1"}], {"apps/v1": doc})
        self.assertEqual(
            got["resources"]["apps/v1"]["deployments"],
            {"kind": "Deployment", "namespaced": True, "singularName": "deployment", "verbs": ["get", "watch"],
             "shortNames": ["deploy"], "categories": ["all"]},
        )
        self.assertEqual(got["resources"]["apps/v1"]["deployments/scale"]["group"], "autoscaling")
        with self.assertRaises(ValueError):
            surface.normalize_discovery("v", [], [], {"apps/v2": doc})


if __name__ == "__main__":
    unittest.main()
