#!/usr/bin/env python3
"""Offline unit tests for tools/helm-chart-installs/test_helm_chart_installs.py
(PYTHONOPTIMIZE=1 safe).

The checks of the gate are pure functions over recorded evidence. These tests
build the evidence of a correct run (`good_evidence`) and then corrupt it the
way a broken server would — `--wait` returning early, an object left behind
after uninstall, a missing release Secret, ... — and require the matching
check (and with it the run) to fail.
"""

from __future__ import annotations

import argparse
import base64
import copy
import gzip
import io
import json
import pathlib
import sys
import tarfile
import time
import unittest
from typing import Any
from unittest import mock

TOOLS_DIR = pathlib.Path(__file__).resolve().parent
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

import test_helm_chart_installs as mod  # noqa: E402

T0 = 1_800_000_000.0  # wall-clock start of `helm install`
NS = "hci-helmX"
REL = mod.RELEASE
MANIFEST_V1 = "\n".join(f"---\nkind: {k}\nmessage: v1" for k in ("ServiceAccount", "Secret", "ConfigMap", "Role", "RoleBinding", "Service", "Deployment"))
MANIFEST_V2 = MANIFEST_V1.replace("message: v1", "message: v2")


def ts(epoch: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(epoch))


def cmd(*display: str, rc: int | None = 0, stdout: str = "", stderr: str = "", start: float = T0, duration: float = 0.1, js: Any = None) -> dict[str, Any]:
    rec: dict[str, Any] = {
        "step": "t", "tool": display[0], "argv": ["/bin/" + display[0], *display[1:]], "display": list(display),
        "rc": rc, "stdout": stdout, "stderr": stderr, "t_start": start, "t_end": start + duration, "duration_s": duration,
    }  # fmt: skip
    if js is not None:
        rec["json"] = js
    return rec


def helm_managed(slot: str, fields: dict[str, Any] | None = None) -> dict[str, Any]:
    return {"manager": "helm", "operation": "Apply" if slot == "4" else "Update", "fieldsV1": fields or {"f:metadata": {}}}


def obj(name: str, slot: str, **extra: Any) -> dict[str, Any]:
    return {"metadata": {"name": name, "uid": f"uid-{name}", "managedFields": [helm_managed(slot)]}, **extra}


def template(checksum: str) -> dict[str, Any]:
    return {"metadata": {"annotations": {"checksum/config": checksum}}, "spec": {"containers": [{"name": "c"}]}}


def deployment(name: str, slot: str, checksum: str, revision: int, available: bool = True, oob: bool = False) -> dict[str, Any]:
    n = 1 if available else 0
    d = obj(
        name, slot,
        spec={"replicas": 1, "template": template(checksum)},
        status={
            "observedGeneration": revision, "replicas": 1, "updatedReplicas": 1, "readyReplicas": n, "availableReplicas": n,
            "conditions": [{"type": "Available", "status": "True" if available else "False"}],
        },
    )  # fmt: skip
    d["metadata"].update(generation=revision, annotations={"deployment.kubernetes.io/revision": str(revision)})
    if oob and name.endswith("-backend"):
        d["metadata"]["annotations"][mod.OOB_ANNOTATION] = mod.OOB_VALUE
        d["spec"]["revisionHistoryLimit"] = mod.OOB_HISTORY_LIMIT
    return d


def replicaset(dep: str, suffix: str, replicas: int) -> dict[str, Any]:
    return {
        "metadata": {"name": f"{dep}-{suffix}", "uid": f"uid-{dep}-{suffix}", "ownerReferences": [{"kind": "Deployment", "name": dep, "uid": f"uid-{dep}"}]},
        "spec": {"replicas": replicas},
        "status": {"replicas": replicas, "readyReplicas": replicas},
    }


def pod(dep: str, suffix: str, created: float, ready_at: float, ready: bool = True) -> dict[str, Any]:
    rs = f"{dep}-{suffix}"
    return {
        "metadata": {"name": f"{rs}-abcde", "uid": f"uid-pod-{rs}", "creationTimestamp": ts(created), "ownerReferences": [{"kind": "ReplicaSet", "name": rs, "uid": f"uid-{rs}"}]},
        "status": {"phase": "Running", "podIP": "10.244.0.9", "conditions": [{"type": "Ready", "status": "True" if ready else "False", "lastTransitionTime": ts(ready_at)}]},
    }


def encode_release(rel: dict[str, Any]) -> str:
    return base64.b64encode(base64.b64encode(gzip.compress(json.dumps(rel).encode()))).decode()


def release_payload(slot: str, revision: int = 1, status: str = "deployed") -> dict[str, Any]:
    rel = {
        "name": REL, "namespace": NS, "version": revision, "manifest": MANIFEST_V1,
        "info": {"status": status, "last_deployed": "2027-01-15T08:00:00.5Z"},
        "chart": {"metadata": {"name": "rk-two-tier", "version": "0.1.0"}},
    }  # fmt: skip
    if slot == "4":
        rel["apply_method"] = "ssa"
    return rel


def release_secret(revision: int, status: str, payload: dict[str, Any] | None = None, name: str = REL) -> dict[str, Any]:
    return {
        "metadata": {"name": mod.release_secret_name(name, revision), "labels": {"owner": "helm", "name": name, "status": status, "version": str(revision)}},
        "type": mod.RELEASE_SECRET_TYPE,
        "data": {"release": encode_release(payload) if payload else "<omitted>"},
    }


def snap(slot: str, release: str = REL, **kinds: list[dict[str, Any]]) -> dict[str, Any]:
    """A namespace snapshot: the namespace defaults plus `kinds`."""
    objects: dict[str, list[dict[str, Any]]] = {k: [] for k in mod.RESOURCES}
    objects["configmaps"].append({"metadata": {"name": "kube-root-ca.crt"}})
    objects["serviceaccounts"].append({"metadata": {"name": "default"}})
    for kind, items in kinds.items():
        objects[kind] = objects[kind] + items
    return {"t": T0, "namespace": NS, "objects": objects, "errors": {}}


def world(slot: str, release: str = REL, message: str = "v1", stage: str = "install", oob: bool = False, secrets: list[dict[str, Any]] | None = None, available: bool = True) -> dict[str, Any]:
    """Snapshot of a healthy release at `stage` (install | upgrade | rollback)."""
    checksum = {"install": "aaa", "upgrade": "bbb", "rollback": "aaa"}[stage]
    revision = {"install": 1, "upgrade": 2, "rollback": 3}[stage]
    deps, rsets, pods = [], [], []
    for dep in mod.release_deployments(release):
        deps.append(deployment(dep, slot, checksum, revision, available=available, oob=oob))
        active = "rs2" if stage == "upgrade" else "rs1"
        rsets.append(replicaset(dep, "rs1", 1 if active == "rs1" else 0))
        if stage != "install":
            rsets.append(replicaset(dep, "rs2", 1 if active == "rs2" else 0))
        pods.append(pod(dep, active, T0 + 0.4, T0 + 6.0, ready=available))
    cm = obj(f"{release}-config", slot, data={"message": message})
    if oob:
        cm["data"][mod.OOB_CM_KEY] = mod.OOB_VALUE
    names = mod.chart_objects(release)
    return snap(
        slot, release,
        deployments=deps, replicasets=rsets, pods=pods, configmaps=[cm],
        services=[obj(n, slot, spec={"clusterIP": "10.96.0.7"}) for n in names["services"]],
        serviceaccounts=[obj(n, slot) for n in names["serviceaccounts"]],
        roles=[obj(n, slot) for n in names["roles"]],
        rolebindings=[obj(n, slot) for n in names["rolebindings"]],
        secrets=[obj(n, slot, type="Opaque") for n in names["secrets"]] + (secrets or []),
        endpointslices=[{"metadata": {"name": f"{d}-x", "labels": {"kubernetes.io/service-name": d}}, "endpoints": [{"addresses": ["10.244.0.9"], "conditions": {"ready": True}}]} for d in names["services"]],
    )  # fmt: skip


def history(*statuses: str) -> list[dict[str, Any]]:
    out = [{"revision": i + 1, "status": s, "chart": "rk-two-tier-0.1.0", "description": "x"} for i, s in enumerate(statuses)]
    if len(out) >= 3:
        out[2]["description"] = "Rollback to 1"
    return out


def good_evidence(slot: str, mode: str = mod.MODE_REAL) -> dict[str, Any]:
    """Evidence of a run in which the server behaved exactly like upstream."""
    version = {"3": "v3.22.1", "4": "v4.3.2"}[slot]
    payload = release_payload(slot)
    min_wait = 5 if mode == mod.MODE_REAL else 2
    ev: dict[str, Any] = {
        "helm": {"slot": slot, "version": version},
        "mode": mode,
        "namespace": NS,
        "release": REL,
        "chart": {"name": "rk-two-tier", "version": "0.1.0", "message": "v1", "image": "x"},
        "helm_version": cmd("helm", "version", stdout=version),
        "install": {
            "cmd": cmd("helm", "install", REL, "chart", "--wait", "--timeout", "180s", stdout="STATUS: deployed\n", duration=6.5),
            "min_wait_s": min_wait,
            "at_return": world(slot, secrets=[release_secret(1, "deployed")]),
            "samples": [
                {"t_s": 0.0, "present": False, "available": {f"{REL}-backend": False, f"{REL}-frontend": False}},
                {"t_s": 1.0, "present": True, "available": {f"{REL}-backend": False, f"{REL}-frontend": False}},
                {"t_s": 6.4, "present": True, "available": {f"{REL}-backend": True, f"{REL}-frontend": True}},
            ],
        },
        "release_secret": {
            "kubectl_owner_helm": cmd("kubectl", "get", "secret", "-l", "owner=helm", js={"items": [release_secret(1, "deployed", payload)]}),
            "helm_list": cmd("helm", "list", js=[{"name": REL, "namespace": NS, "revision": "1", "status": "deployed", "chart": "rk-two-tier-0.1.0"}]),
            "helm_status": cmd("helm", "status", js={"name": REL, "version": 1, "info": {"status": "deployed", "last_deployed": payload["info"]["last_deployed"]}}),
            "helm_history": cmd("helm", "history", js=history("deployed")),
            "helm_get_manifest": cmd("helm", "get", "manifest", stdout=MANIFEST_V1 + "\n"),
        },
        "out_of_band": {"cmds": [cmd("kubectl", "patch"), cmd("kubectl", "annotate"), cmd("kubectl", "patch")], "applied": world(slot, oob=True)},
        "upgrade": {
            "cmd": cmd("helm", "upgrade", REL, "chart", "--wait"),
            "message": "v2",
            "at_return": world(slot, message="v2", stage="upgrade", oob=True),
            "settled": world(slot, message="v2", stage="upgrade", oob=True, secrets=[release_secret(1, "superseded"), release_secret(2, "deployed")]),
            "settle": {"ok": True, "elapsed_s": 0.5, "timeout_s": 90.0},
            "history": cmd("helm", "history", js=history("superseded", "deployed")),
            "status": cmd("helm", "status", js={"name": REL, "version": 2, "info": {"status": "deployed"}}),
        },
        "rollback": {
            "cmd": cmd("helm", "rollback", REL, "1", "--wait"),
            "settled": world(slot, stage="rollback", oob=True, secrets=[release_secret(1, "superseded"), release_secret(2, "superseded"), release_secret(3, "deployed")]),
            "settle": {"ok": True, "elapsed_s": 0.5, "timeout_s": 90.0},
            "history": cmd("helm", "history", js=history("superseded", "superseded", "deployed")),
            "manifest_1": cmd("helm", "get", "manifest", stdout=MANIFEST_V1),
            "manifest_2": cmd("helm", "get", "manifest", stdout=MANIFEST_V2),
            "manifest_3": cmd("helm", "get", "manifest", stdout=MANIFEST_V1),
        },
    }
    statuses = ["superseded", "superseded", "deployed"]
    if slot == "4":
        hijacked = world(slot, message="hijacked", stage="rollback", oob=True)
        mod.by_name(hijacked["objects"]["configmaps"])[f"{REL}-config"]["metadata"]["managedFields"].append(
            {"manager": mod.FIELD_MANAGER_OOB, "operation": "Update", "fieldsV1": {"f:data": {"f:message": {}, f"f:{mod.OOB_CM_KEY}": {}}}}
        )
        forced = world(slot, message="v4", stage="rollback", oob=True)
        mod.by_name(forced["objects"]["configmaps"])[f"{REL}-config"]["metadata"]["managedFields"] = [
            helm_managed(slot, {"f:data": {"f:message": {}}}),
            {"manager": mod.FIELD_MANAGER_OOB, "operation": "Update", "fieldsV1": {"f:data": {f"f:{mod.OOB_CM_KEY}": {}}}},
        ]
        ev["conflict"] = {
            "hijack": cmd("kubectl", "patch"),
            "hijacked_value": "hijacked",
            "cmd": cmd("helm", "upgrade", rc=1, stderr=f"Error: UPGRADE FAILED: conflict occurred while applying object: {mod.CONFLICT_TEXT}\n"),
            "after_conflict": hijacked,
            "history": cmd("helm", "history", js=history("superseded", "superseded", "deployed", "failed")),
            "forced": cmd("helm", "upgrade", "--force-conflicts"),
            "forced_value": "v4",
            "after_forced": forced,
            "settle": {"ok": True, "elapsed_s": 0.5, "timeout_s": 90.0},
        }
        statuses = ["superseded", "superseded", "superseded", "failed", "deployed"]
    kept = [release_secret(i + 1, s) for i, s in enumerate(statuses[:-1])] + [release_secret(len(statuses), "uninstalled")]
    ev["uninstall"] = {
        "before": world(slot, stage="rollback", oob=True),
        "history_before": cmd("helm", "history", js=history(*statuses)),
        "keep_history": {
            "cmd": cmd("helm", "uninstall", REL, "--wait", "--timeout", "120s", "--keep-history", stdout=f'release "{REL}" uninstalled\n'),
            "at_return": snap(slot, secrets=kept),
            "final": snap(slot, secrets=kept),
            "settle": {"ok": True, "elapsed_s": 2.5, "timeout_s": 90.0},
            "status": cmd("helm", "status", js={"name": REL, "info": {"status": "uninstalled"}}),
            "history": cmd("helm", "history", js=history(*statuses[:-1], "uninstalled")),
            "list_uninstalled": cmd("helm", "list", "--uninstalled", js=[{"name": REL, "status": "uninstalled"}]),
        },
        "purge": {
            "cmd": cmd("helm", "uninstall", REL, "--wait"),
            "final": snap(slot),
            "settle": {"ok": True, "elapsed_s": 0.1, "timeout_s": 90.0},
            "kubectl_owner_helm": cmd("kubectl", "get", "secret", js={"items": []}),
            "status": cmd("helm", "status", rc=1, stderr="Error: release: not found\n"),
            "list": cmd("helm", "list", js=[]),
            "list_uninstalled": cmd("helm", "list", "--uninstalled", js=[]),
        },
    }
    ev["wait_timeout"] = {
        "variant": "backend-never-listens",
        "namespace": NS + "-wait",
        "release": mod.WAIT_RELEASE,
        "timeout_s": 20,
        "cmd": cmd("helm", "install", "--wait", "--timeout", "20s", rc=1, stderr=f"Error: INSTALLATION FAILED: {mod.TIMEOUT_TEXT}\n", duration=20.2),
        "at_return": world(slot, release=mod.WAIT_RELEASE, available=False),
        "status": cmd("helm", "status", js={"name": mod.WAIT_RELEASE, "info": {"status": "failed"}}),
        "uninstall": cmd("helm", "uninstall", "--wait"),
        "final": snap(slot),
        "settle": {"ok": True, "elapsed_s": 2.0, "timeout_s": 90.0},
    }
    if mode == mod.MODE_REAL:
        ev["cross_pod"] = {
            "expected": {"install": "v1", "upgrade": "v2", "rollback": "v1"},
            "observed": {
                stage: {"status": 200, "body": body, "frontend_pod_ip": "10.244.0.9", "backend_endpoint_ready": True}
                for stage, body in (("install", "v1"), ("upgrade", "v2"), ("rollback", "v1"))
            },
        }
    return ev


def failed(ev: dict[str, Any]) -> dict[str, list[str]]:
    return {r["id"]: r["failures"] for r in mod.evaluate(ev) if r["ok"] is False}


class EvidenceCase(unittest.TestCase):
    def assert_only_fails(self, ev: dict[str, Any], check_id: str, needle: str = "") -> None:
        got = failed(ev)
        self.assertEqual(sorted(got), [check_id], got)
        self.assertIn(needle, " | ".join(got[check_id]))
        report = mod.summarize({ev["helm"]["slot"]: {"checks": mod.evaluate(ev)}}, ev["mode"], [])
        self.assertEqual(report["status"], "FAIL")


class TestGoodRun(EvidenceCase):
    def test_correct_run_passes_every_check(self) -> None:
        for slot in mod.HELM_SLOTS:
            for mode in (mod.MODE_REAL, mod.MODE_FAKE):
                results = mod.evaluate(good_evidence(slot, mode))
                self.assertEqual([r for r in results if r["ok"] is False], [], (slot, mode))
                ids = [r["id"] for r in results]
                self.assertEqual("ssa-conflict-like-upstream" in ids, slot == "4")
                skipped = [r["id"] for r in results if r["ok"] is None]
                self.assertEqual(skipped, [] if mode == mod.MODE_REAL else ["cross-pod-service-traffic"])

    def test_every_exit_criterion_has_a_check_for_both_helm_versions(self) -> None:
        for crit in mod.EXIT_CRITERIA:
            for slot in mod.HELM_SLOTS:
                self.assertTrue([c for c in mod.CHECKS if c[1] == crit and slot in c[2] and mod.MODE_REAL in c[3]], (crit, slot))

    def test_summary_pass_needs_real_mode_and_every_pinned_helm(self) -> None:
        def run(mode: str, slots: tuple[str, ...] = mod.HELM_SLOTS, teardown: list[str] | None = None) -> dict[str, Any]:
            return mod.summarize({s: {"checks": mod.evaluate(good_evidence(s, mode))} for s in slots}, mode, teardown or [])

        real = run(mod.MODE_REAL)
        self.assertEqual(real["status"], "PASS")
        self.assertEqual({c: v["helm"] for c, v in real["exit_criteria"].items()}, {c: {"3": True, "4": True} for c in mod.EXIT_CRITERIA})
        fake = run(mod.MODE_FAKE)
        self.assertEqual(fake["status"], "PREFLIGHT-PASS")
        # The pre-flight never claims EC2: cross-pod Service traffic was not observable.
        self.assertEqual(fake["exit_criteria"]["EC2"]["helm"], {"3": None, "4": None})
        self.assertEqual(run(mod.MODE_REAL, slots=("3",))["status"], "FAIL")
        self.assertEqual(run(mod.MODE_REAL, slots=("4",))["status"], "FAIL")
        self.assertEqual(run(mod.MODE_REAL, teardown=["server left its nft table"])["status"], "FAIL")


class TestWaitNegativeControls(EvidenceCase):
    """EC2: a `--wait` that returned early, or never waited, must fail."""

    CHECK = "install-wait-observes-readiness"

    def test_wait_returned_before_deployments_were_available(self) -> None:
        for slot in mod.HELM_SLOTS:
            ev = good_evidence(slot)
            ev["install"]["at_return"] = world(slot, available=False, secrets=[release_secret(1, "deployed")])
            self.assert_only_fails(ev, self.CHECK, "condition Available is 'False'")

    def test_wait_returned_before_a_pod_became_ready(self) -> None:
        ev = good_evidence("4")
        # helm returned 3s in (wall clock), the pods only became Ready at +6s.
        ev["install"]["cmd"].update(t_end=T0 + 3.0, duration_s=5.5)
        self.assert_only_fails(ev, self.CHECK, "before pod")

    def test_wait_shorter_than_the_readiness_delay(self) -> None:
        ev = good_evidence("3")
        ev["install"]["cmd"]["duration_s"] = 1.2
        self.assert_only_fails(ev, self.CHECK, "before the chart's readiness delay of 5s")

    def test_readiness_that_took_no_time(self) -> None:
        ev = good_evidence("3")
        for p in ev["install"]["at_return"]["objects"]["pods"]:
            p["status"]["conditions"][0]["lastTransitionTime"] = p["metadata"]["creationTimestamp"]
        self.assert_only_fails(ev, self.CHECK, "readiness took no measurable time")

    def test_wait_that_observed_nothing(self) -> None:
        ev = good_evidence("4")
        ev["install"]["samples"] = [s for s in ev["install"]["samples"] if all(s["available"].values())]
        self.assert_only_fails(ev, self.CHECK, "present but unavailable")

    def test_install_without_wait_flag_or_failed(self) -> None:
        ev = good_evidence("3")
        ev["install"]["cmd"]["argv"].remove("--wait")
        self.assert_only_fails(ev, self.CHECK, "did not pass --wait")
        ev = good_evidence("3")
        ev["install"]["cmd"]["rc"] = 1
        self.assertIn(self.CHECK, failed(ev))

    def test_impossible_readiness_must_time_out(self) -> None:
        check = "wait-fails-with-timeout"
        ev = good_evidence("3")
        ev["wait_timeout"]["cmd"].update(rc=0, stderr="")
        self.assert_only_fails(ev, check, "succeeded although readiness is impossible")
        ev = good_evidence("4")
        ev["wait_timeout"]["cmd"]["stderr"] = "Error: INSTALLATION FAILED: something else\n"
        self.assert_only_fails(ev, check, "did not report the timeout")
        ev = good_evidence("4")
        ev["wait_timeout"]["cmd"]["duration_s"] = 3.0
        self.assert_only_fails(ev, check, "before its --timeout of 20s")
        ev = good_evidence("3")
        ev["wait_timeout"]["at_return"] = world("3", release=mod.WAIT_RELEASE)
        self.assert_only_fails(ev, check, "vacuous")
        ev = good_evidence("3")
        ev["wait_timeout"]["cmd"].update(rc=None, timed_out=True)
        self.assert_only_fails(ev, check, "hung past its own --timeout")
        ev = good_evidence("3")
        ev["wait_timeout"]["final"] = world("3", release=mod.WAIT_RELEASE, available=False)
        self.assert_only_fails(ev, check, "left objects behind")

    def test_cross_pod_traffic_is_required_with_real_containers(self) -> None:
        check = "cross-pod-service-traffic"
        ev = good_evidence("3")
        ev["cross_pod"]["observed"]["upgrade"]["body"] = "v1"
        self.assert_only_fails(ev, check, "upgrade: frontend served")
        ev = good_evidence("4")
        ev["cross_pod"]["observed"]["install"] = {"status": None, "error": "ConnectionRefusedError"}
        self.assert_only_fails(ev, check, "install: frontend served")
        ev = good_evidence("4")
        ev["cross_pod"]["observed"]["rollback"]["backend_endpoint_ready"] = False
        self.assert_only_fails(ev, check, "no ready EndpointSlice endpoint")
        ev = good_evidence("3")
        del ev["cross_pod"]
        self.assert_only_fails(ev, check, "no recorded evidence for cross_pod")


class TestReleaseSecretNegativeControls(EvidenceCase):
    """EC1: the release Secret must be stored, listed and consistent."""

    CHECK = "release-secret-stored-and-listed"

    def test_missing_release_secret(self) -> None:
        for slot in mod.HELM_SLOTS:
            ev = good_evidence(slot)
            ev["release_secret"]["kubectl_owner_helm"]["json"] = {"items": []}
            got = failed(ev)
            self.assertIn(self.CHECK, got)
            self.assertIn("lists [], want ['sh.helm.release.v1.demo.v1']", got[self.CHECK][0])
            # (the apply-method check reads the same Secret, so it fails too: never a pass)
            self.assertLessEqual(set(got), {self.CHECK, "apply-method"})

    def test_listing_failed_or_wrong_secret(self) -> None:
        ev = good_evidence("3")
        ev["release_secret"]["kubectl_owner_helm"]["rc"] = 1
        self.assertIn(self.CHECK, failed(ev))
        ev = good_evidence("3")
        ev["release_secret"]["kubectl_owner_helm"]["json"]["items"][0]["type"] = "Opaque"
        self.assert_only_fails(ev, self.CHECK, "type is 'Opaque'")
        ev = good_evidence("4")
        ev["release_secret"]["kubectl_owner_helm"]["json"]["items"][0]["metadata"]["labels"]["status"] = "pending-install"
        self.assert_only_fails(ev, self.CHECK, "label status='pending-install'")

    def test_helm_views_must_agree_with_the_secret(self) -> None:
        for key, mutate, needle in (
            ("helm_list", lambda c: c["json"].clear(), "helm list disagrees"),
            ("helm_status", lambda c: c["json"].update(version=2), "helm status disagrees"),
            ("helm_history", lambda c: c["json"][0].update(status="failed"), "helm history disagrees"),
            ("helm_get_manifest", lambda c: c.update(stdout=MANIFEST_V2), "helm get manifest differs"),
        ):
            ev = good_evidence("4")
            mutate(ev["release_secret"][key])
            self.assert_only_fails(ev, self.CHECK, needle)

    def test_corrupt_payload(self) -> None:
        ev = good_evidence("3")
        ev["release_secret"]["kubectl_owner_helm"]["json"]["items"][0]["data"]["release"] = "!!not-base64!!"
        self.assertIn("does not decode", failed(ev)[self.CHECK][0])
        ev = good_evidence("3")
        payload = release_payload("3")
        payload["hooks"] = [{"name": "pre-install-job"}]
        ev["release_secret"]["kubectl_owner_helm"]["json"]["items"][0]["data"]["release"] = encode_release(payload)
        self.assert_only_fails(ev, self.CHECK, "carries hooks")


class TestUninstallNegativeControls(EvidenceCase):
    """EC3: anything left behind after uninstall must fail."""

    CHECK = "uninstall-leaves-no-orphans"

    def test_leftover_objects_after_uninstall(self) -> None:
        for kind, leftover, needle in (
            ("pods", pod(f"{REL}-backend", "rs1", T0, T0 + 6), "pods/demo-backend-rs1-abcde"),
            ("replicasets", replicaset(f"{REL}-frontend", "rs2", 0), "replicasets/demo-frontend-rs2"),
            ("services", {"metadata": {"name": f"{REL}-backend"}}, "services/demo-backend"),
            ("endpointslices", {"metadata": {"name": f"{REL}-backend-x"}}, "endpointslices/demo-backend-x"),
            ("configmaps", {"metadata": {"name": f"{REL}-config"}}, "configmaps/demo-config"),
            ("rolebindings", {"metadata": {"name": f"{REL}-config-reader"}}, "rolebindings/demo-config-reader"),
        ):
            for phase in ("keep_history", "purge"):
                ev = good_evidence("3")
                ev["uninstall"][phase]["final"]["objects"][kind].append(copy.deepcopy(leftover))
                self.assert_only_fails(ev, self.CHECK, needle)

    def test_pod_left_terminating(self) -> None:
        ev = good_evidence("4")
        stuck = pod(f"{REL}-frontend", "rs1", T0, T0 + 6)
        stuck["metadata"]["deletionTimestamp"] = ts(T0 + 60)
        ev["uninstall"]["purge"]["final"]["objects"]["pods"].append(stuck)
        self.assert_only_fails(ev, self.CHECK, "pods/demo-frontend-rs1-abcde (terminating)")

    def test_release_secrets_kept_only_on_request(self) -> None:
        ev = good_evidence("3")
        ev["uninstall"]["purge"]["final"]["objects"]["secrets"].append(release_secret(3, "uninstalled"))
        self.assert_only_fails(ev, self.CHECK, "secrets/sh.helm.release.v1.demo.v3")
        ev = good_evidence("3")
        ev["uninstall"]["purge"]["kubectl_owner_helm"]["json"]["items"].append(release_secret(3, "uninstalled"))
        self.assert_only_fails(ev, self.CHECK, "still listed")
        ev = good_evidence("4")
        ev["uninstall"]["keep_history"]["final"]["objects"]["secrets"].pop(0)
        self.assert_only_fails(ev, self.CHECK, "--keep-history kept release Secrets")
        ev = good_evidence("4")
        ev["uninstall"]["keep_history"]["final"]["objects"]["secrets"][-1]["metadata"]["labels"]["status"] = "deployed"
        self.assert_only_fails(ev, self.CHECK, "want 'uninstalled'")

    def test_unsettled_unlistable_or_vacuous(self) -> None:
        ev = good_evidence("3")
        ev["uninstall"]["keep_history"]["settle"]["ok"] = False
        self.assert_only_fails(ev, self.CHECK, "still present")
        ev = good_evidence("3")
        ev["uninstall"]["purge"]["final"]["errors"]["pods"] = "HTTP 500"
        self.assert_only_fails(ev, self.CHECK, "pods: could not be listed")
        ev = good_evidence("3")
        ev["uninstall"]["before"]["objects"]["pods"] = []
        self.assert_only_fails(ev, self.CHECK, "vacuous")
        ev = good_evidence("3")
        ev["uninstall"]["purge"]["status"].update(rc=0, stderr="")
        self.assert_only_fails(ev, self.CHECK, "still finds the release")


class TestUpgradeRollbackNegativeControls(EvidenceCase):
    def test_upgrade_must_roll_and_scale_down(self) -> None:
        check = "upgrade-rolls-deployments"
        ev = good_evidence("3")
        old = [rs for rs in ev["upgrade"]["settled"]["objects"]["replicasets"] if rs["metadata"]["name"].endswith("rs1")]
        old[0]["spec"]["replicas"] = old[0]["status"]["replicas"] = 1
        self.assertIn("was not scaled down to 0", " ".join(failed(ev)[check]))
        ev = good_evidence("4")
        mod.by_name(ev["upgrade"]["settled"]["objects"]["configmaps"])[f"{REL}-config"]["data"]["message"] = "v1"
        self.assert_only_fails(ev, check, "ConfigMap message is 'v1'")
        ev = good_evidence("4")
        ev["upgrade"]["settled"] = world("4", message="v2", stage="install", oob=True, secrets=[release_secret(1, "superseded"), release_secret(2, "deployed")])
        self.assertIn("want 1 new + 1 old ReplicaSet", " ".join(failed(ev)[check]))
        ev = good_evidence("3")
        ev["upgrade"]["history"]["json"][1]["status"] = "failed"
        self.assert_only_fails(ev, check, "helm history after upgrade")
        ev = good_evidence("3")
        ev["upgrade"]["settled"]["objects"]["secrets"] = [s for s in ev["upgrade"]["settled"]["objects"]["secrets"] if not s["metadata"]["name"].endswith(".v2")]
        self.assert_only_fails(ev, check, "release Secrets after upgrade")

    def test_out_of_band_fields_must_survive(self) -> None:
        check = "out-of-band-fields-preserved"
        for slot in mod.HELM_SLOTS:
            ev = good_evidence(slot)
            del mod.by_name(ev["upgrade"]["settled"]["objects"]["configmaps"])[f"{REL}-config"]["data"][mod.OOB_CM_KEY]
            self.assert_only_fails(ev, check, "after upgrade: ConfigMap key")
            ev = good_evidence(slot)
            mod.by_name(ev["rollback"]["settled"]["objects"]["deployments"])[f"{REL}-backend"]["spec"]["revisionHistoryLimit"] = 10
            self.assert_only_fails(ev, check, "after rollback: Deployment spec.revisionHistoryLimit")

    def test_apply_method_per_helm_major(self) -> None:
        check = "apply-method"
        ev = good_evidence("4")
        for d in ev["install"]["at_return"]["objects"]["deployments"]:
            d["metadata"]["managedFields"][0]["operation"] = "Update"
        self.assert_only_fails(ev, check, "want ['Apply']")
        ev = good_evidence("3")
        mod.by_name(ev["upgrade"]["settled"]["objects"]["configmaps"])[f"{REL}-config"]["metadata"]["managedFields"][0]["operation"] = "Apply"
        self.assert_only_fails(ev, check, "want ['Update']")
        ev = good_evidence("4")
        payload = release_payload("4")
        payload["apply_method"] = "csa"
        ev["release_secret"]["kubectl_owner_helm"]["json"]["items"][0]["data"]["release"] = encode_release(payload)
        self.assert_only_fails(ev, check, "apply_method='csa'")

    def test_ssa_conflict_must_match_upstream(self) -> None:
        check = "ssa-conflict-like-upstream"
        ev = good_evidence("4")
        ev["conflict"]["cmd"].update(rc=0, stderr="")
        self.assert_only_fails(ev, check, "did not fail on the conflicting owner")
        ev = good_evidence("4")
        ev["conflict"]["cmd"]["stderr"] = 'Error: UPGRADE FAILED: Apply failed with 1 conflict: conflict with "" using v1: .data.message'
        self.assert_only_fails(ev, check, "did not report upstream's conflict")
        ev = good_evidence("4")
        mod.by_name(ev["conflict"]["after_conflict"]["objects"]["configmaps"])[f"{REL}-config"]["data"]["message"] = "v4"
        self.assert_only_fails(ev, check, "refused upgrade still changed")
        ev = good_evidence("4")
        mod.by_name(ev["conflict"]["after_forced"]["objects"]["configmaps"])[f"{REL}-config"]["metadata"]["managedFields"][0]["fieldsV1"] = {"f:metadata": {}}
        self.assert_only_fails(ev, check, "helm (Apply) does not own data.message")
        self.assertNotIn(check, [r["id"] for r in mod.evaluate(good_evidence("3"))])

    def test_rollback_must_restore_revision_1(self) -> None:
        check = "rollback-restores-revision-1"
        ev = good_evidence("3")
        ev["rollback"]["manifest_3"]["stdout"] = MANIFEST_V2
        self.assert_only_fails(ev, check, "revision 3 differs from revision 1")
        ev = good_evidence("4")
        ev["rollback"]["settled"] = world("4", message="v1", stage="upgrade", oob=True, secrets=[release_secret(3, "deployed")])
        got = " ".join(failed(ev)[check])
        self.assertIn("pod template after rollback differs", got)
        self.assertIn("are not revision 1's", got)
        ev = good_evidence("3")
        ev["rollback"]["history"]["json"][2]["description"] = "Upgrade complete"
        self.assert_only_fails(ev, check, "not the rollback to 1")
        ev = good_evidence("3")
        mod.by_name(ev["rollback"]["settled"]["objects"]["configmaps"])[f"{REL}-config"]["data"]["message"] = "v2"
        self.assert_only_fails(ev, check, "ConfigMap message after rollback")


class TestMissingEvidence(EvidenceCase):
    def test_aborted_run_never_passes(self) -> None:
        for slot in mod.HELM_SLOTS:
            full = good_evidence(slot)
            ev = {k: full[k] for k in ("helm", "mode", "namespace", "release", "chart", "helm_version")}
            ev["aborted"] = "helm install --wait failed: rc=1"
            results = {r["id"]: r for r in mod.evaluate(ev)}
            self.assertTrue(results["helm-version-pinned"]["ok"])
            self.assertFalse(results["run-completed"]["ok"])
            for cid, _, slots, _, _ in mod.CHECKS:
                if slot in slots and cid != "helm-version-pinned":
                    self.assertIs(results[cid]["ok"], False, cid)
                    self.assertIn("no recorded evidence", results[cid]["failures"][0])

    def test_malformed_evidence_is_a_failure_not_a_crash(self) -> None:
        ev = good_evidence("3")
        ev["install"]["at_return"]["objects"]["pods"][0]["status"]["conditions"][0]["lastTransitionTime"] = "yesterday"
        self.assertIn("unsupported timestamp", failed(ev)["install-wait-observes-readiness"][0])
        ev = good_evidence("3")
        ev["upgrade"]["settled"]["objects"]["deployments"] = "not-a-list"
        self.assertIn("upgrade-rolls-deployments", failed(ev))

    def test_unidentified_evidence_never_passes(self) -> None:
        for broken in ({"mode": mod.MODE_REAL}, {"helm": {"slot": "3"}}, {"helm": {"slot": "5"}, "mode": mod.MODE_REAL}, {"helm": {"slot": "4"}, "mode": "dry-run"}):
            results = mod.evaluate(broken)
            self.assertEqual([r["ok"] for r in results], [False], broken)
            self.assertEqual(mod.summarize({"3": {"checks": results}, "4": {"checks": results}}, mod.MODE_FAKE, [])["status"], "FAIL")
        good = {s: {"checks": mod.evaluate(good_evidence(s))} for s in mod.HELM_SLOTS}
        self.assertEqual(mod.summarize(good, "dry-run", [])["status"], "FAIL")
        skipped = {s: {"checks": [{"id": "x", "exit_criterion": "EC1", "ok": None, "skipped": "y"}]} for s in mod.HELM_SLOTS}
        self.assertEqual(mod.summarize(skipped, mod.MODE_FAKE, [])["status"], "FAIL")

    def test_wrong_helm_binary(self) -> None:
        ev = good_evidence("4")
        ev["helm_version"]["stdout"] = "v3.22.1"
        self.assert_only_fails(ev, "helm-version-pinned", "pinned 'v4.3.2'")


class TestChartAndInputs(unittest.TestCase):
    def test_chart_inputs_of_the_repository_chart(self) -> None:
        chart = mod.chart_inputs()
        self.assertEqual((chart["name"], chart["version"], chart["message"]), (mod.CHART_NAME, "0.1.0", "v1"))
        self.assertEqual(chart["replicas"], {"backend": 1, "frontend": 1})
        self.assertGreaterEqual(chart["startup_delay_s"], 3)
        self.assertEqual(mod.min_wait_seconds(chart, mod.MODE_REAL), chart["startup_delay_s"])
        self.assertEqual(mod.min_wait_seconds(chart, mod.MODE_FAKE), chart["probe_initial_delay_s"])
        self.assertLess(mod.min_wait_seconds(chart, mod.MODE_REAL), mod.WAIT_FAIL_TIMEOUT_S)

    def test_chart_shape(self) -> None:
        templates = {p.name: p.read_text(encoding="utf-8") for p in (mod.CHART_DIR / "templates").iterdir()}
        text = "\n".join(templates.values())
        for kind, count in (("Deployment", 2), ("Service", 2), ("ConfigMap", 1), ("Secret", 1), ("ServiceAccount", 1), ("Role", 1), ("RoleBinding", 1)):
            self.assertEqual(len([ln for ln in text.splitlines() if ln == f"kind: {kind}"]), count, kind)
        self.assertNotIn("helm.sh/hook", text)
        self.assertNotIn("kind: Job", text)
        # The frontend's readiness probe is the call to the backend Service DNS name.
        frontend = templates["frontend.yaml"]
        probe = frontend[frontend.index("readinessProbe:") : frontend.index("volumeMounts:")]
        self.assertIn('wget -q -T 2 -O /srv/www/.fetch "${BACKEND_URL}/${TOKEN}/message"', probe)
        self.assertIn('value: "http://{{ include "rk-two-tier.backendHost" . }}:{{ .Values.backend.port }}"', frontend)
        self.assertIn("{{ .Release.Name }}-backend.{{ .Release.Namespace }}.svc.{{ .Values.clusterDomain }}", templates["_helpers.tpl"])
        self.assertFalse([p for p in mod.CHART_DIR.rglob("*") if p.suffix == ".md"])
        # Every object the chart renders is known to the leftover / apply-method checks.
        self.assertEqual(sum(len(v) for v in mod.chart_objects("x").values()), 9)

    def test_pinned_image_validation(self) -> None:
        digest = "sha256:" + "ab" * 32
        repo = mod.IMAGE_REPOS[0]
        self.assertEqual(mod.validate_pinned_image(f"{repo}:1.37.0-1@{digest}"), (f"{repo}:1.37.0-1", digest))
        for bad in (f"{repo}:1.37.0-1", f"{repo}@sha256:short", f"docker.io/evil/busybox:1@{digest}", f"{repo}-evil:1@{digest}", "", None):
            with self.assertRaises(mod.VerificationError):
                mod.validate_pinned_image(bad)  # type: ignore[arg-type]

    def test_parse_simple_yaml(self) -> None:
        got = mod.parse_simple_yaml('# c\na: 1\nb:\n  c: "x: y"  # tail\n  d: true\n  e: {}\nf: text # note\ng:\n  h:\n    i: -3\nj: k\n')
        self.assertEqual(got, {"a": 1, "b": {"c": "x: y", "d": True, "e": {}}, "f": "text", "g": {"h": {"i": -3}}, "j": "k"})
        for bad in ("a:\n  - 1\n", "a: [1]\n", "a: |\n  x\n", "\ta: 1\n", "a b\n"):
            with self.assertRaises(mod.VerificationError):
                mod.parse_simple_yaml(bad)


class TestHelpers(unittest.TestCase):
    def test_decode_release_roundtrip_and_time(self) -> None:
        rel = release_payload("4")
        self.assertEqual(mod.decode_release(release_secret(1, "deployed", rel)), rel)
        with self.assertRaises(mod.VerificationError):
            mod.decode_release({"data": {}})
        self.assertEqual(mod.parse_k8s_time("1970-01-01T00:01:00Z"), 60.0)
        self.assertEqual(mod.parse_k8s_time("1970-01-01T00:01:00.250Z"), 60.25)
        for bad in ("1970-01-01 00:01:00", None, "1970-01-01T00:01:00+01:00"):
            with self.assertRaises(mod.VerificationError):
                mod.parse_k8s_time(bad)

    def test_leftovers_and_field_ownership(self) -> None:
        self.assertEqual(mod.leftovers(snap("3")), [])
        kept = snap("3", secrets=[release_secret(1, "uninstalled")])
        self.assertEqual(mod.leftovers(kept, keep_release_secrets=True), [])
        self.assertEqual(mod.leftovers(kept), ["secrets/sh.helm.release.v1.demo.v1"])
        cm = {"metadata": {"managedFields": [
            {"manager": "helm", "operation": "Apply", "fieldsV1": {"f:data": {"f:message": {}}}},
            {"manager": "helm", "operation": "Apply", "subresource": "status", "fieldsV1": {"f:data": {"f:other": {}}}},
        ]}}  # fmt: skip
        self.assertTrue(mod.manager_owns(cm, "helm", "Apply", "f:data", "f:message"))
        self.assertFalse(mod.manager_owns(cm, "helm", "Update", "f:data", "f:message"))
        self.assertFalse(mod.manager_owns(cm, "helm", "Apply", "f:data", "f:other"))
        self.assertEqual(mod.helm_field_operations(cm), ["Apply"])

    def test_snapshot_strips_release_payload_and_reports_errors(self) -> None:
        class Kube:
            def get(self, path: str, timeout: float = 15.0) -> tuple[int, Any]:
                if path.endswith("/secrets"):
                    return 200, {"items": [release_secret(1, "deployed", release_payload("3")), {"type": "Opaque", "data": {"token": "eA=="}}]}
                if path.endswith("/pods"):
                    return 500, {"kind": "Status"}
                return 200, {"items": []}

        got = mod.snapshot(Kube(), "ns")
        self.assertEqual(got["errors"], {"pods": "HTTP 500"})
        self.assertRegex(got["objects"]["secrets"][0]["data"]["release"], r"^<\d+ base64 chars omitted>$")
        self.assertEqual(got["objects"]["secrets"][1]["data"], {"token": "eA=="})
        self.assertIn("pods: could not be listed (HTTP 500)", mod.leftovers(got))

    def test_compact_report_keeps_the_facts(self) -> None:
        ev = good_evidence("4")
        small = mod.compact(ev)
        json.dumps(small)
        dep = small["install"]["at_return"]["objects"]["deployments"][0]
        self.assertEqual((dep["name"], dep["available"], dep["managers"]), ("demo-backend", "True", ["helm:Apply"]))
        self.assertNotIn("argv", small["install"]["cmd"])
        self.assertEqual(small["install"]["cmd"]["rc"], 0)
        long_cmd = cmd("helm", "get", stdout="x" * 5000)
        self.assertLess(len(mod.compact(long_cmd)["stdout"]), 1600)
        self.assertEqual(ev["install"]["at_return"]["objects"]["deployments"][0]["spec"]["replicas"], 1)  # input untouched

    def test_poll(self) -> None:
        values = iter([1, 2, 3])
        got, how = mod.poll(lambda: next(values), lambda v: v == 3, timeout_s=5.0, interval_s=0.0)
        self.assertEqual((got, how["ok"]), (3, True))
        got, how = mod.poll(lambda: "never", lambda v: False, timeout_s=0.0)
        self.assertEqual((got, how["ok"]), ("never", False))


class TestDriverContract(unittest.TestCase):
    """What the driver sends: only flags Helm would get against upstream."""

    ALLOWED_HELM_FLAGS = {"--wait", "--timeout", "--namespace", "--set", "--set-string", "-o", "--keep-history", "--revision", "--force-conflicts", "--uninstalled", "--template"}

    def record(self, slot: str, mode: str) -> list[dict[str, Any]]:
        calls: list[dict[str, Any]] = []

        class Rec:
            def run(self, step: str, tool: str, args: list[str], timeout: float = 60.0, parse_json: bool = False) -> dict[str, Any]:
                rec = cmd(tool, *args, js=[] if parse_json else None)
                rec["step"] = step
                calls.append(rec)
                return rec

        class Kube:
            def get(self, path: str, timeout: float = 15.0) -> tuple[int, Any]:
                return 200, {"items": []}

        chart = mod.chart_inputs()
        with mock.patch.object(mod, "SETTLE_TIMEOUT_S", 0.0):
            ev = mod.Lifecycle(slot, {"version": "v"}, Rec(), Kube(), mode, chart, mod.CHART_DIR).run()  # type: ignore[arg-type]
        self.assertNotIn("aborted", ev)
        return calls

    def test_helm_gets_no_workaround_flags(self) -> None:
        for slot in mod.HELM_SLOTS:
            for mode in (mod.MODE_REAL, mod.MODE_FAKE):
                calls = self.record(slot, mode)
                helm_calls = [c for c in calls if c["tool"] == f"helm{slot}"]
                verbs = [c["display"][1] for c in helm_calls]
                for verb in ("install", "upgrade", "rollback", "uninstall", "list", "status", "history", "get"):
                    self.assertIn(verb, verbs)
                for c in helm_calls:
                    flags = {a for a in c["display"][1:] if a.startswith("-")}
                    self.assertLessEqual(flags, self.ALLOWED_HELM_FLAGS, c["display"])
                    sets = [c["display"][i + 1] for i, a in enumerate(c["display"]) if a in ("--set", "--set-string")]
                    for kv in sets:
                        self.assertRegex(kv, r"^(message=v\d|backend\.serve=false|nodeSelector\.rustkube\\\.io/no-such-node=true)$")
                forced = [c["step"] for c in helm_calls if "--force-conflicts" in c["display"]]
                self.assertEqual(forced, ["helm4/conflict-forced-upgrade"] if slot == "4" else [])
                waits = {c["display"][1] for c in helm_calls if "--wait" in c["display"]}
                self.assertEqual(waits, {"install", "upgrade", "rollback", "uninstall"})
                impossible = [c for c in helm_calls if c["step"].endswith("/install-impossible")][0]["display"]
                self.assertEqual("backend.serve=false" in impossible, mode == mod.MODE_REAL)

    def test_client_environment_is_neutral(self) -> None:
        import tempfile

        with tempfile.TemporaryDirectory() as td:
            env = mod.client_env(pathlib.Path(td), pathlib.Path(td) / "admin.kubeconfig")
        self.assertEqual(sorted(k for k in env if k.startswith("HELM_")), ["HELM_CACHE_HOME", "HELM_CONFIG_HOME", "HELM_DATA_HOME"])
        self.assertTrue(all(v.startswith(td) for k, v in env.items() if k.startswith("HELM_") or k in ("HOME", "KUBECONFIG")))

    def test_helm_pins_are_one_3x_and_one_4x_with_checksums(self) -> None:
        versions = json.loads(mod.SKEW_VERSIONS.read_text(encoding="utf-8"))["helm"]
        self.assertEqual(sorted(versions), list(mod.HELM_SLOTS))
        for slot in mod.HELM_SLOTS:
            self.assertTrue(versions[slot]["version"].startswith(f"v{slot}."))
            for art in versions[slot]["artifacts"].values():
                self.assertRegex(art["sha256"], r"^[0-9a-f]{64}$")
                self.assertTrue(art["url"].startswith("https://get.helm.sh/helm-" + versions[slot]["version"]))


class TestCliAndStaging(unittest.TestCase):
    def args(self, *argv: str) -> argparse.Namespace:
        return mod.parse_args(list(argv))

    def test_exactly_one_mode(self) -> None:
        mod.validate_cli_args(self.args("--fake-runtime"))
        mod.validate_cli_args(self.args("--node-local"))
        mod.validate_cli_args(self.args("--ssh-host", "example-node"))
        for bad in ([], ["--node-local", "--fake-runtime"], ["--ssh-host=-oProxyCommand=id"], ["--node-local", "--work-dir", "/"],
                    ["--node-local", "--helm", "5"], ["--node-local", "--helm", "3,3"], ["--node-local", "--cluster-domain", "example.org"],
                    ["--node-local", "--coredns-image", "registry.k8s.io/coredns/coredns:v1.13.1"]):  # fmt: skip
            with self.assertRaises(mod.VerificationError):
                mod.validate_cli_args(self.args(*bad))

    def test_run_dir_must_be_a_fresh_child_of_the_work_dir(self) -> None:
        ok = "/tmp/w/" + mod.RUN_DIR_PREFIX + "1-2"
        self.assertEqual(mod.validate_run_dir_under_base(ok, "/tmp/w"), ok)
        for run_dir, base in (("/tmp/w", "/tmp/w"), ("/tmp/w/other", "/tmp/w"), (ok + "/sub", "/tmp/w"), ("/tmp/w/../" + mod.RUN_DIR_PREFIX + "1", "/tmp/w"), (ok, "relative")):
            with self.assertRaises(mod.VerificationError):
                mod.validate_run_dir_under_base(run_dir, base)

    def test_stage_tar_is_self_contained(self) -> None:
        with tarfile.open(fileobj=io.BytesIO(mod.build_stage_tar()), mode="r:gz") as tf:
            members = {m.name: m for m in tf.getmembers()}
        for want in (
            "tools/helm-chart-installs/test_helm_chart_installs.py",
            "tools/helm-chart-installs/chart/Chart.yaml",
            "tools/helm-chart-installs/chart/values.yaml",
            "tools/helm-chart-installs/chart/templates/frontend.yaml",
            "tools/coredns-stock/test_coredns_stock.py",
            "tools/kubectl-skew-harness/versions.json",
            "tools/kubectl-skew-harness/skewharness/install.py",
        ):
            self.assertIn(want, members)
        self.assertTrue(all(m.isfile() and m.uid == 0 and not (m.mode & 0o077) for m in members.values()))
        self.assertFalse([n for n in members if n.startswith("/") or ".." in n or "__pycache__" in n])

    def test_real_cluster_gives_pods_off_node_egress(self) -> None:
        # The CoreDNS gate keeps its default (no source NAT); this gate opts in.
        import tempfile

        self.assertTrue(mod.POD_EGRESS_MASQUERADE)
        for want in (False, True):
            with tempfile.TemporaryDirectory() as tmp:
                conf_dir, _ = mod.cds.write_cni_config(pathlib.Path(tmp), ip_masq=want)
                conf = json.loads((conf_dir / "10-rk-coredns.conflist").read_text(encoding="utf-8"))
            self.assertIs(conf["plugins"][0]["ipMasq"], want)
        with tempfile.TemporaryDirectory() as tmp:
            conf_dir, _ = mod.cds.write_cni_config(pathlib.Path(tmp))
            conf = json.loads((conf_dir / "10-rk-coredns.conflist").read_text(encoding="utf-8"))
        self.assertIs(conf["plugins"][0]["ipMasq"], False)

    def test_remote_command(self) -> None:
        argv = mod.remote_argv(self.args("--ssh-host", "example-node", "--work-dir", "/tmp/w", "--helm", "4"), "/tmp/w/" + mod.RUN_DIR_PREFIX + "stage-x")
        self.assertEqual(argv[:4], ["sudo", "python3", "/tmp/w/rk-helm-run-stage-x/tools/helm-chart-installs/test_helm_chart_installs.py", "--node-local"])
        self.assertEqual(argv[argv.index("--bin-dir") + 1], "/tmp/w/rk-helm-run-stage-x/bin")
        self.assertEqual(argv[argv.index("--helm") + 1], "4")
        self.assertNotIn("--fake-runtime", argv)
        script = mod.remote_stage_script("/tmp/w")
        self.assertIn(mod.RUN_DIR_PREFIX + "stage-XXXXXXXXXX", script)
        self.assertIn("umask 077", script)


if __name__ == "__main__":
    unittest.main()
