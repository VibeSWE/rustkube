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

    def test_fixture_is_canonical(self):
        self.assertEqual((HERE / "surface.json").read_text(), surface.dump(FIXTURE))

    def test_expected_surface_passes_and_reopen_is_only_for_done_owners(self):
        failures, report = surface.compare(FIXTURE, surface.expected_surface(FIXTURE, STATUSES), STATUSES)
        self.assertEqual(failures, [])
        self.assertEqual(len(report["served"]) + len(report["expectedMissing"]) + len(report["reopen"]), 121)
        for key, entry in FIXTURE["reopen"].items():
            self.assertEqual(STATUSES[entry["node"]], "done", key)
            self.assertGreater(len(entry["evidence"]), 40, key)
        # Coordination: owned by nodes still in flight, never served here.
        missing = {e["resource"]: e["node"] for e in report["expectedMissing"]}
        self.assertEqual(missing["batch/v1/cronjobs"], "rk-controllers-rest")
        self.assertEqual(missing["autoscaling/v2/horizontalpodautoscalers"], "rk-controllers-rest")
        self.assertEqual(missing["resource.k8s.io/v1/resourceclaims"], "rk-scheduler-preemption-dra")
        self.assertEqual(missing["v1/pods/log"], "test-kubectl-krew-plugins")


class CompareTest(unittest.TestCase):
    def setUp(self):
        self.served = surface.expected_surface(FIXTURE, STATUSES)

    def failures(self, fixture=FIXTURE, statuses=STATUSES):
        return surface.compare(fixture, self.served, statuses)[0]

    def test_unserved_resource_of_a_done_node_names_resource_and_node(self):
        del self.served["resources"]["batch/v1"]["jobs"]
        self.assertIn("batch/v1/jobs: owned by done node rk-controllers-workloads but NOT served", self.failures())
        del self.served["resources"]["storage.k8s.io/v1"]["csinodes/status"]
        self.assertIn(
            "storage.k8s.io/v1/csinodes/status: owned by done node rk-controllers-storage but NOT served", self.failures()
        )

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
            self.assertTrue(got[0].startswith(f"v1/pods: {field} differs from upstream (owner rk-apiserver-core)"), got)
            pods.clear()
            pods.update(saved)
        scale = self.served["resources"]["apps/v1"]["deployments/scale"]
        scale["version"] = "v2"
        self.assertTrue(self.failures()[0].startswith("apps/v1/deployments/scale: version differs"))

    def test_expected_missing_resource_must_not_be_served(self):
        self.served["resources"]["batch/v1"]["cronjobs"] = FIXTURE["upstream"]["resources"]["batch/v1"]["cronjobs"]
        got = self.failures()
        self.assertEqual(len(got), 1, got)
        self.assertTrue(got[0].startswith("batch/v1/cronjobs: expected-missing (owner rk-controllers-rest is todo) but served"))

    def test_nothing_outside_upstream_is_served(self):
        self.served["resources"]["v1"]["widgets"] = {}
        self.assertEqual(self.failures(), ["v1/widgets: served but not part of the upstream v1.37.3 surface"])

    def test_group_and_version_lists_follow_the_resources(self):
        self.served["groups"] = [g for g in self.served["groups"] if g["name"] != "batch"]
        self.assertTrue(any(f.startswith("/apis groups:") for f in self.failures()))

    def test_reopen_entries_cannot_hide_anything(self):
        fixture = copy.deepcopy(FIXTURE)
        fixture["reopen"]["batch/v1/jobs"] = {"node": "rk-controllers-workloads", "evidence": "GET -> 404"}
        self.assertEqual(
            self.failures(fixture),
            ["batch/v1/jobs: listed in reopen but served: delete the entry (owner rk-controllers-workloads)"],
        )
        del self.served["resources"]["batch/v1"]["jobs"]
        del self.served["resources"]["batch/v1"]["jobs/status"]
        # ... nor the rest of its resource (`jobs/status` has no entry).
        self.assertIn(
            "batch/v1/jobs/status: owned by done node rk-controllers-workloads but NOT served", self.failures(fixture)
        )
        reopened = dict(STATUSES, **{"rk-controllers-workloads": "todo"})
        self.assertIn(
            "batch/v1/jobs: reopen entry is stale, owner rk-controllers-workloads is todo: delete the entry",
            self.failures(fixture, reopened),
        )
        fixture["reopen"]["batch/v1/jobs"] = {"node": "rk-apf", "evidence": " "}
        got = self.failures(fixture)
        self.assertIn("batch/v1/jobs: reopen entry names 'rk-apf' but the owner is 'rk-controllers-workloads'", got)
        self.assertIn("batch/v1/jobs: reopen entry without evidence", got)
        fixture["reopen"] = {"batch/v1/nope": {"node": "rk-apf", "evidence": "x"}}
        self.assertIn("batch/v1/nope: reopen entry does not name an upstream resource", self.failures(fixture))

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
