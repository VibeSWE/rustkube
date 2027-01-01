#!/usr/bin/env python3
"""Offline unit tests for tools/sonobuoy-quick (no cluster, no network).

    python3 -m unittest discover -s tools/sonobuoy-quick -p 'test_unit.py' -v
    PYTHONOPTIMIZE=1 python3 -m unittest discover -s tools/sonobuoy-quick -p 'test_unit.py' -v
    PYTHONOPTIMIZE=2 python3 -m unittest discover -s tools/sonobuoy-quick -p 'test_unit.py' -v

End-to-end flows run the real `run_gate` against executable fakes of
`sonobuoy` and `kubectl` (FAKE_TOOL below) that keep cluster state in a JSON
file, so teardown is observed exactly as the harness would see it.
"""

from __future__ import annotations

import ast
import contextlib
import errno
import fcntl
import gc
import gzip
import hashlib
import io
import json
import os
import pathlib
import re
import shlex
import shutil
import signal
import stat
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import types
import unittest
from typing import Any
from unittest import mock

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import test_sonobuoy_quick as sq  # noqa: E402

QUICK_TEST = "[sig-node] Pods should be submitted and removed [NodeConformance] [Conformance]"

RUSTKUBE_VERSION = {
    "clientVersion": {"gitVersion": "v1.37.3"},
    "serverVersion": {
        "major": "1", "minor": "38", "gitVersion": "v1.38.0", "gitCommit": "rustkube",
        "compiler": "rustc", "goVersion": "rustc", "platform": "linux/amd64",
    },
}
K3S_VERSION = {
    "serverVersion": {
        "major": "1", "minor": "37", "gitVersion": "v1.37.3+k3s1",
        "gitCommit": "0123456789abcdef0123456789abcdef01234567", "compiler": "gc", "goVersion": "go1.25.1",
    }
}


def node(name: str, ready: bool = True) -> dict[str, Any]:
    return {
        "metadata": {"name": name},
        "status": {"conditions": [{"type": "Ready", "status": "True" if ready else "False"}], "nodeInfo": {"kubeletVersion": "v1.38.0"}},
    }


def junit_xml(cases: list[tuple[str, str, float, str]], suite_failures: int = 0) -> bytes:
    """cases: (name, status attribute, time, child element or '')."""
    rows = []
    for name, status, t, child in cases:
        esc = name.replace("&", "&amp;").replace('"', "&quot;").replace("<", "&lt;")
        rows.append(f'    <testcase name="{esc}" classname="Kubernetes e2e suite" status="{status}" time="{t}">{child}</testcase>')
    body = "\n".join(rows)
    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        f'<testsuites tests="{len(cases)}" failures="{suite_failures}" errors="0">\n'
        f'  <testsuite name="Kubernetes e2e suite" tests="{len(cases)}" failures="{suite_failures}" errors="0" skipped="0">\n'
        f"{body}\n  </testsuite>\n</testsuites>\n"
    ).encode()


PASSING_CASES = [
    ("[SynchronizedBeforeSuite]", "passed", 1.5, ""),
    (QUICK_TEST, "passed", 12.25, ""),
    ("[sig-apps] Deployment should do things [Conformance]", "skipped", 0, '<skipped message="skipped"></skipped>'),
    ("[SynchronizedAfterSuite]", "passed", 0.5, ""),
]


def make_tarball(path: pathlib.Path, members: dict[str, bytes], prefix: str = "", symlinks: dict[str, str] | None = None) -> pathlib.Path:
    with tarfile.open(path, "w:gz") as tf:
        for name, data in members.items():
            info = tarfile.TarInfo(prefix + name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
        for name, target in (symlinks or {}).items():
            info = tarfile.TarInfo(prefix + name)
            info.type = tarfile.SYMTYPE
            info.linkname = target
            tf.addfile(info)
    return path


def results_members(junit: bytes | None) -> dict[str, bytes]:
    m = {
        "meta/config.json": b'{"Version":"v0.57.5"}',
        "plugins/systemd-logs/results/node-a/node-a.json": b"{}",
        "serverversion.json": json.dumps(RUSTKUBE_VERSION["serverVersion"]).encode(),
    }
    if junit is not None:
        m["plugins/e2e/results/global/junit_01.xml"] = junit
        m["plugins/e2e/sonobuoy_results.yaml"] = b"name: e2e\nstatus: passed\n"
    return m


def report_text(passed: int, failed: int, skipped: int, status: str = "passed") -> str:
    return f"Plugin: e2e\nStatus: {status}\nTotal: {passed + failed + skipped}\nPassed: {passed}\nFailed: {failed}\nSkipped: {skipped}\n"


def detailed_text(items: list[tuple[str, str]]) -> str:
    return "".join(json.dumps({"name": n, "status": s, "meta": {"path": "e2e|junit_01.xml"}}) + "\n" for n, s in items)


FAKE_TOOL = r'''
import json, os, pathlib, shutil, signal, sys

scenario = json.loads(pathlib.Path(os.environ["FAKE_SCENARIO"]).read_text())
state_path = pathlib.Path(scenario["state_path"])
state = json.loads(state_path.read_text())
tool = pathlib.Path(sys.argv[0]).name
args = sys.argv[1:]
with open(scenario["log_path"], "a") as fh:
    fh.write(json.dumps({"tool": tool, "args": args}) + "\n")

def save():
    state_path.write_text(json.dumps(state))

def out(obj):
    sys.stdout.write(obj if isinstance(obj, str) else json.dumps(obj))
    sys.exit(0)

FOREIGN_NS = {"uid": "uid-foreign", "annotations": {}}

def ns_obj():
    ns = state.get("ns")
    if not ns:
        return None
    ns = ns if isinstance(ns, dict) else FOREIGN_NS
    return {"apiVersion": "v1", "kind": "Namespace",
            "metadata": {"name": "sonobuoy", "uid": ns["uid"], "annotations": ns.get("annotations") or {},
                         "creationTimestamp": ns.get("created", "2026-12-05T00:00:00Z")}}

RBAC_KINDS = {"clusterrole.rbac.authorization.k8s.io": ("ClusterRole", "clusterroles"),
              "clusterrolebinding.rbac.authorization.k8s.io": ("ClusterRoleBinding", "clusterrolebindings")}
KIND_TO_RBAC = {v[0]: (k, v[1]) for k, v in RBAC_KINDS.items()}

def rbac_uid(full):
    if full in state.get("rbac_uids", {}):
        return state["rbac_uids"][full]
    meta = state.get("rbac_meta", {}).get(full)
    if isinstance(meta, dict) and meta.get("uid"):
        return meta["uid"]
    return "uid-" + full.split("/", 1)[1] + "-" + RBAC_KINDS[full.split("/", 1)[0]][1]

def rbac_obj(full):
    prefix, name = full.split("/", 1)
    saved = state.get("rbac_meta", {}).get(full)
    if isinstance(saved, dict):
        labels = dict(saved.get("labels") or {})
        annotations = dict(saved.get("annotations") or {})
        created = saved.get("created", scenario.get("rbac_created", "2026-12-05T00:00:10Z"))
    else:
        labels = {"component": "sonobuoy", "namespace": name.rsplit("sonobuoy-serviceaccount-", 1)[-1]}
        annotations = {}
        created = scenario.get("rbac_created", "2026-12-05T00:00:10Z")
    doc = {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": RBAC_KINDS[prefix][0],
           "metadata": {"name": name, "uid": rbac_uid(full),
                        "labels": labels,
                        "annotations": annotations,
                        "creationTimestamp": created}}
    if isinstance(saved, dict):
        for extra_key in ("roleRef", "subjects", "rules"):
            if extra_key in saved:
                doc[extra_key] = saved[extra_key]
    return doc

def maybe_signal(op):
    """Astra R6 P1-4: SIGTERM the harness (our parent) while it waits on THIS call."""
    if op in (scenario.get("signal_parent_on") or []):
        with open(scenario["log_path"], "a") as fh:
            fh.write(json.dumps({"tool": "signal", "args": [op]}) + "\n")
        os.kill(os.getppid(), signal.SIGTERM)
        import time; time.sleep(0.3)

def conflict(kind, name, want, got):
    sys.stderr.write(f'Error from server (Conflict): Operation cannot be fulfilled on {kind} "{name}": '
                     f'Precondition failed: UID in precondition: {want}, UID in object meta: {got}\n')
    sys.exit(1)

if tool == "kubectl":
    if args[:1] == ["--kubeconfig"]:
        args = args[2:]
    if args[:3] == ["version", "-o", "json"]:
        if scenario.get("version") is None:
            sys.stderr.write("The connection to the server was refused\n"); sys.exit(1)
        out(scenario["version"])
    if args[:2] == ["get", "nodes"]:
        out({"items": scenario["nodes"]})
    if args[:2] == ["create", "-f"]:
        doc = json.loads(pathlib.Path(args[2]).read_text())
        kind = doc.get("kind")
        meta = doc.get("metadata") or {}
        if kind in KIND_TO_RBAC:
            prefix, plural = KIND_TO_RBAC[kind]
            name = meta["name"]
            full = f"{prefix}/{name}"
            race_rbac = scenario.get("race_create_rbac")
            if race_rbac is True or race_rbac == kind:
                if full not in state["rbac"]:
                    state["rbac"].append(full)
                state.setdefault("rbac_meta", {})[full] = {
                    "uid": f"uid-foreign-race-{plural}",
                    "labels": {"component": "sonobuoy", "namespace": "sonobuoy"},
                    "annotations": {},
                    "created": "2026-12-05T00:00:01Z",
                }
                save()
            if scenario.get("create_rbac_rc"):
                sys.stderr.write("Unable to connect to the server: i/o timeout\n"); sys.exit(scenario["create_rbac_rc"])
            if full in state["rbac"]:
                sys.stderr.write(f'Error from server (AlreadyExists): {plural}.rbac.authorization.k8s.io "{name}" already exists\n')
                sys.exit(1)
            state["rbac"].append(full)
            saved_meta = {
                "uid": f"uid-ours-{plural}-1234",
                "labels": dict(meta.get("labels") or {}),
                "annotations": dict(meta.get("annotations") or {}),
                "created": scenario.get("rbac_created", "2026-12-05T00:00:01Z"),
            }
            for extra_key in ("roleRef", "subjects", "rules"):
                if extra_key in doc:
                    saved_meta[extra_key] = doc[extra_key]
            state.setdefault("rbac_meta", {})[full] = saved_meta
            if scenario.get("create_rbac_commit_late") == kind:
                # Astra R8 P1-4: the response is lost and the server commits the
                # create only AFTER the harness's first GET of the name.
                state["rbac"].remove(full)
                state.setdefault("late_commit", {})[full] = state["rbac_meta"].pop(full)
                save()
                sys.stderr.write("Unable to connect to the server: net/http: request canceled (Client.Timeout exceeded)\n")
                sys.exit(1)
            created_resp = rbac_obj(full)
            omit_spec = scenario.get("create_rbac_omit_marker")
            omit_active = (
                omit_spec == True
                or (isinstance(omit_spec, str) and omit_spec in ("label", "annotation", "uid"))
                or (isinstance(omit_spec, dict) and omit_spec.get("kind") in (None, kind))
            )
            if omit_active:
                field = omit_spec.get("field", "label") if isinstance(omit_spec, dict) else (omit_spec if isinstance(omit_spec, str) else "label")
                if field == "label":
                    created_resp["metadata"]["labels"].pop("rustkube.io/sonobuoy-run-id", None)
                elif field == "annotation":
                    created_resp["metadata"]["annotations"].pop("rustkube.io/sonobuoy-run-id", None)
                elif field == "uid":
                    created_resp["metadata"].pop("uid", None)
            swap_spec = scenario.get("swap_rbac_uid_after_create")
            if swap_spec is True or swap_spec == kind:
                state["rbac_meta"][full]["uid"] = f"uid-swapped-B-{plural}"
            save()
            # Astra R7 P1-1: the server has COMMITTED the create; the response is still in flight.
            maybe_signal("rbac_create:" + kind)
            lost_spec = scenario.get("create_rbac_commit_then_fail")
            if lost_spec is True or lost_spec == kind:
                if scenario.get("replace_lost_rbac_without_nonce"):
                    # Astra R8 P1-3: a controller deletes + recreates the object from the
                    # same body, markers and a fresh timestamp: new UID, no secret nonce.
                    m = state["rbac_meta"][full]
                    m["uid"] = "uid-controller-replacement"
                    m["labels"].pop("rustkube.io/sonobuoy-quick-nonce", None)
                    save()
                sys.stderr.write("Unable to connect to the server: net/http: request canceled (Client.Timeout exceeded)\n")
                sys.exit(1)
            out(created_resp)
        maybe_signal("ns_create")
        if scenario.get("race_create"):
            state["ns"] = dict(FOREIGN_NS); save()
        if scenario.get("create_rc"):
            sys.stderr.write("Unable to connect to the server: i/o timeout\n"); sys.exit(scenario["create_rc"])
        if state.get("ns"):
            sys.stderr.write('Error from server (AlreadyExists): error when creating "ns.json": namespaces "sonobuoy" already exists\n')
            sys.exit(1)
        state["ns"] = {"uid": "uid-ours-1234", "annotations": meta.get("annotations") or {}}
        save()
        out(ns_obj())
    if args[:1] == ["get"]:
        what = args[1]
        if what == "namespace" and "json" in args:
            maybe_signal("ns_get")
            if scenario.get("ns_get_rc"):
                sys.stderr.write("Unable to connect to the server\n"); sys.exit(scenario["ns_get_rc"])
            if ns_obj() is None:
                sys.stderr.write('Error from server (NotFound): namespaces "sonobuoy" not found\n'); sys.exit(1)
            obj = ns_obj()
            if scenario.get("swap_ns_after_owner_read") and isinstance(state["ns"], dict) and state["ns"]["uid"] == "uid-ours-1234":
                # Astra R3 race: the ownership read sees UID A, then the namespace is deleted and
                # recreated (UID B, even carrying our run-id annotation) before the delete starts.
                state["ns"] = {"uid": "uid-replacement-B", "annotations": dict(state["ns"].get("annotations") or {})}
                save()
            out(obj)
        if what == "namespace":
            out("namespace/sonobuoy\n" if state["ns"] else "")
        if what == "namespaces":
            out("".join(n + "\n" for n in state["e2e_ns"]))
        if what in ("clusterrole", "clusterrolebinding"):
            prefix = "clusterrole.rbac.authorization.k8s.io" if what == "clusterrole" else "clusterrolebinding.rbac.authorization.k8s.io"
            full = f"{prefix}/{args[2]}"
            late = state.get("late_commit") or {}
            if full in late:  # Astra R8 P1-4: absent for THIS read, committed right after it
                state["rbac"].append(full)
                state.setdefault("rbac_meta", {})[full] = late.pop(full)
                save()
                if "--ignore-not-found" in args:
                    out("")
                sys.stderr.write(f'Error from server (NotFound): {what}s "{args[2]}" not found\n'); sys.exit(1)
            if full not in state["rbac"]:
                if "--ignore-not-found" in args:
                    out("")
                sys.stderr.write(f'Error from server (NotFound): {what}s "{args[2]}" not found\n'); sys.exit(1)
            if "json" in args:
                out(rbac_obj(full))
            out(full + "\n")
        if what == "clusterroles,clusterrolebindings" and "json" in args:
            if scenario.get("rbac_list_json_rc"):  # Astra R7 P1-2: transient label-selected LIST failure
                sys.stderr.write("Error from server (InternalError): etcdserver: request timed out\n")
                sys.exit(scenario["rbac_list_json_rc"])
            sel = dict(kv.split("=", 1) for kv in args[args.index("-l") + 1].split(",")) if "-l" in args else {}
            items = [rbac_obj(n) for n in state["rbac"]]
            items = [o for o in items if all(o["metadata"]["labels"].get(k) == v for k, v in sel.items())]
            if scenario.get("swap_rbac_after_list"):  # RBAC deleted + recreated under the same names
                state["rbac_uids"] = {n: "uid-rbac-B-" + n for n in state["rbac"]}
                save()
            out({"apiVersion": "v1", "kind": "List", "items": items})
        if what == "clusterroles,clusterrolebindings":
            sel = dict(kv.split("=", 1) for kv in args[args.index("-l") + 1].split(",")) if "-l" in args else {}
            matched = [n for n in state["rbac"] if all(rbac_obj(n)["metadata"]["labels"].get(k) == v for k, v in sel.items())]
            out("".join(n + "\n" for n in matched))
        if what == "customresourcedefinitions":
            if state.get("ran"):
                maybe_signal("verify")
            out("".join(n + "\n" for n in state.get("crds", [])))
    if args[:2] == ["delete", "--raw"]:
        path = args[2]
        body = json.loads(pathlib.Path(args[args.index("-f") + 1]).read_text())
        if body.get("kind") != "DeleteOptions":
            sys.stderr.write("fake kubectl: delete body is not DeleteOptions\n"); sys.exit(2)
        want = (body.get("preconditions") or {}).get("uid")
        if not want:
            sys.stderr.write("fake kubectl: refusing an unconditioned delete\n"); sys.exit(2)
        if path == "/api/v1/namespaces/sonobuoy":
            maybe_signal("ns_delete")
            if scenario.get("ns_delete_rc"):
                sys.stderr.write("Unable to connect to the server\n"); sys.exit(scenario["ns_delete_rc"])
            obj = ns_obj()
            if obj is None:
                sys.stderr.write('Error from server (NotFound): namespaces "sonobuoy" not found\n'); sys.exit(1)
            if obj["metadata"]["uid"] != want:
                conflict("namespaces", "sonobuoy", want, obj["metadata"]["uid"])
            state["ns"] = state["ns"] if scenario.get("leak_ns") else False
            save(); out(json.dumps({"kind": "Status", "status": "Success"}))
        for prefix, (kind, plural) in RBAC_KINDS.items():
            base = "/apis/rbac.authorization.k8s.io/v1/" + plural + "/"
            if path.startswith(base):
                maybe_signal("rbac_delete")
                full = prefix + "/" + path[len(base):]
                if full not in state["rbac"]:
                    sys.stderr.write(f'Error from server (NotFound): {plural} not found\n'); sys.exit(1)
                if rbac_uid(full) != want:
                    conflict(plural, path[len(base):], want, rbac_uid(full))
                if scenario.get("rbac_delete_rc"):  # Astra R8 P1-5: the revocation DELETE fails
                    sys.stderr.write("Unable to connect to the server\n"); sys.exit(scenario["rbac_delete_rc"])
                if scenario.get("rbac_delete_held"):  # Astra R8 P1-5: accepted, but held by a finalizer
                    out(json.dumps({"kind": "Status", "status": "Success"}))
                state["rbac"] = [n for n in state["rbac"] if n != full]
                state.get("rbac_meta", {}).pop(full, None)
                save(); out(json.dumps({"kind": "Status", "status": "Success"}))
    sys.stderr.write(f"fake kubectl: unexpected {args}\n"); sys.exit(2)

cmd = args[0]
if cmd == "version":
    out("v0.57.5\n")
if cmd == "run":
    if state.get("ns") and "--skip-preflight" not in args:
        sys.stderr.write("Preflight checks failed\nnamespace already exists\n"); sys.exit(1)
    if not state.get("ns"):
        state["ns"] = {"uid": "uid-sonobuoy-made", "annotations": {}}
    if scenario.get("replace_ns"):  # someone else deleted + recreated the namespace mid-run
        state["ns"] = {"uid": "uid-other-run", "annotations": {"rk-sonobuoy-run-id": "f" * 24}}
    if scenario.get("strip_annotation"):
        state["ns"]["annotations"] = {}
    if scenario.get("drop_ns"):
        state["ns"] = False
    state["ran"] = True
    # The e2e framework deletes its own test namespace unless it leaks.
    state["e2e_ns"] = ["namespace/pods-4242"] if scenario.get("leak_e2e_ns") else []
    rbac_disabled = "--rbac=Disable" in args or "--rbac=disable" in args
    if not rbac_disabled:
        for default_rbac in ("clusterrole.rbac.authorization.k8s.io/sonobuoy-serviceaccount-sonobuoy",
                             "clusterrolebinding.rbac.authorization.k8s.io/sonobuoy-serviceaccount-sonobuoy"):
            if default_rbac not in state["rbac"]:
                state["rbac"].append(default_rbac)
    if scenario.get("foreign_same_ns_rbac"):
        # Astra R4 P1-1: another controller creates a foreign ClusterRole carrying
        # component=sonobuoy,namespace=sonobuoy at claim_time + 1s.
        foreign = "clusterrole.rbac.authorization.k8s.io/foreign-controller-sonobuoy"
        if foreign not in state["rbac"]:
            state["rbac"].append(foreign)
        state.setdefault("rbac_meta", {})[foreign] = {
            "uid": "uid-foreign-controller-999",
            "labels": {"component": "sonobuoy", "namespace": "sonobuoy"},
            "annotations": {},
            "created": "2026-12-05T00:00:01Z",
        }
    if scenario.get("strip_rbac_run_id"):
        for meta in state.get("rbac_meta", {}).values():
            meta.get("labels", {}).pop("rustkube.io/sonobuoy-run-id", None)
    if scenario.get("strip_rbac_component"):
        target_kind = scenario["strip_rbac_component"]
        for full, meta in state.get("rbac_meta", {}).items():
            if target_kind is True or (target_kind == "ClusterRole" and full.startswith("clusterrole.")) or (target_kind == "ClusterRoleBinding" and full.startswith("clusterrolebinding.")):
                meta.get("labels", {}).pop("component", None)
    if scenario.get("strip_rbac_all_labels"):
        for meta in state.get("rbac_meta", {}).values():
            meta["labels"] = {}
    if scenario.get("replace_rbac_same_name"):
        for cr, meta in state.get("rbac_meta", {}).items():
            if cr.startswith("clusterrole.rbac.authorization.k8s.io/sonobuoy-serviceaccount-sonobuoy"):
                meta["uid"] = "uid-replaced-foreign-cr"
                meta["created"] = "2026-12-05T00:00:02Z"
    if scenario.get("foreign_after_preflight"):  # another e2e/Sonobuoy run started after our preflight
        state["e2e_ns"] = state["e2e_ns"] + ["namespace/foreign-e2e-7"]
        state["rbac"] = state["rbac"] + ["clusterrole.rbac.authorization.k8s.io/sonobuoy-serviceaccount-other-run"]
    if scenario.get("leak_crd"):
        state["crds"] = ["customresourcedefinition.apiextensions.k8s.io/" + scenario["leak_crd"]]
    save()
    if scenario.get("run_signal_parent"):
        os.kill(os.getppid(), signal.SIGTERM)
        import time; time.sleep(30)
    sys.exit(scenario.get("run_rc", 0))
if cmd == "status":
    out(scenario["status"])
if cmd == "retrieve":
    dest = pathlib.Path(args[1]) / args[args.index("--filename") + 1]
    if scenario.get("tarball"):
        shutil.copyfile(scenario["tarball"], dest)
    out(str(dest) + "\n")
if cmd == "results":
    if "--mode" in args:
        out(scenario["detailed"])
    out(scenario["report"])
if cmd == "delete":
    if scenario.get("delete_rc", 0) != 0:
        sys.stderr.write("delete failed\n"); sys.exit(scenario["delete_rc"])
    # Upstream v0.57.5: the --namespace namespace + RBAC labelled
    # component=sonobuoy,namespace=<ns>; --all also EVERY e2e namespace and
    # ALL component=sonobuoy RBAC.
    ns_name = args[args.index("--namespace") + 1] if "--namespace" in args else "sonobuoy"
    everything = "--all" in args
    state["ns"] = state["ns"] if scenario.get("leak_ns") else False
    state["rbac"] = [] if everything else [n for n in state["rbac"] if not n.endswith("-" + ns_name)]
    if everything:
        state["e2e_ns"] = []
    save()
    sys.exit(0)
sys.stderr.write(f"fake sonobuoy: unexpected {args}\n"); sys.exit(2)
'''


class FakeCluster:
    """Temp dir with executable fake `sonobuoy`/`kubectl` and a scenario."""

    def __init__(self, tmp: pathlib.Path, **overrides: Any) -> None:
        self.tmp = tmp
        bindir = tmp / "fakebin"
        bindir.mkdir()
        for name in ("sonobuoy", "kubectl"):
            p = bindir / name
            p.write_text(f"#!{sys.executable}\n{FAKE_TOOL}")
            p.chmod(0o700)
        self.kubeconfig = tmp / "kubeconfig"
        self.kubeconfig.write_text("apiVersion: v1\nkind: Config\n")
        self.log_path = tmp / "calls.jsonl"
        self.state_path = tmp / "state.json"
        self.state_path.write_text(json.dumps({"ns": False, "e2e_ns": [], "rbac": []}))
        junit = overrides.pop("junit", junit_xml(PASSING_CASES))
        tarball = make_tarball(tmp / "fixture.tar.gz", results_members(junit))
        self.scenario: dict[str, Any] = {
            "state_path": str(self.state_path),
            "log_path": str(self.log_path),
            "version": RUSTKUBE_VERSION,
            "nodes": [node("node-a")],
            "tarball": str(tarball),
            "status": {
                "status": "complete",
                "plugins": [
                    {"plugin": "e2e", "node": "global", "status": "complete", "result-status": "passed", "result-counts": {"passed": 3, "skipped": 1}},
                    {"plugin": "systemd-logs", "node": "node-a", "status": "complete", "result-status": "passed", "result-counts": {"passed": 1}},
                ],
                "tar-info": {"name": "x.tar.gz", "sha256": hashlib.sha256(tarball.read_bytes()).hexdigest(), "size": tarball.stat().st_size},
            },
            "report": report_text(3, 0, 1),
            "detailed": detailed_text([("[SynchronizedBeforeSuite]", "passed"), (QUICK_TEST, "passed"),
                                       ("[sig-apps] Deployment should do things [Conformance]", "skipped"), ("[SynchronizedAfterSuite]", "passed")]),
        }
        self.scenario.update(overrides)
        self.scenario_path = tmp / "scenario.json"
        self.save()
        self.tools = sq.Tools(bindir / "sonobuoy", bindir / "kubectl", self.kubeconfig, {
            "conformance": "registry.k8s.io/conformance:v1.38.0@sha256:" + "a" * 64,
            "sonobuoy": "sonobuoy/sonobuoy:v0.57.5@sha256:" + "b" * 64,
            "systemd_logs": "sonobuoy/systemd-logs:v0.4@sha256:" + "c" * 64,
        })

    def save(self) -> None:
        self.scenario_path.write_text(json.dumps(self.scenario))

    def set_state(self, **kw: Any) -> None:
        st = json.loads(self.state_path.read_text())
        st.update(kw)
        self.state_path.write_text(json.dumps(st))

    def calls(self, tool: str | None = None) -> list[list[str]]:
        if not self.log_path.exists():
            return []
        rows = [json.loads(line) for line in self.log_path.read_text().splitlines()]
        return [r["args"] for r in rows if tool is None or r["tool"] == tool]

    def sonobuoy_cmds(self) -> list[str]:
        return [a[0] for a in self.calls("sonobuoy")]

    def raw_deletes(self) -> list[str]:
        """API paths of `kubectl delete --raw` (UID-preconditioned) calls, in order."""
        return [a[4] for a in self.calls("kubectl") if a[2:4] == ["delete", "--raw"]]

    def run(self, **opts: Any) -> dict[str, Any]:
        ev: dict[str, Any] = {"errors": []}
        work = self.tmp / "work"
        work.mkdir(exist_ok=True)
        o = sq.GateOptions(teardown_timeout_s=opts.pop("teardown_timeout_s", 2.0), **opts)
        with mock.patch.dict(os.environ, {"FAKE_SCENARIO": str(self.scenario_path)}):
            try:
                sq.run_gate(self.tools, o, work, ev)
            except sq.GateError as exc:
                ev["errors"].append(str(exc))
        return sq.finalize_report(ev, {"mode": "kubeconfig"})


def make_two_node(fc: "FakeCluster") -> "FakeCluster":
    """Turn the default 1-node fixture into a gate-eligible 2-node cluster:
    two inventoried Ready nodes, systemd-logs passed on both."""
    fc.scenario["nodes"] = [node("node-a"), node("node-b")]
    fc.scenario["status"]["plugins"].append(
        {"plugin": "systemd-logs", "node": "node-b", "status": "complete", "result-status": "passed", "result-counts": {"passed": 1}})
    fc.save()
    return fc


@contextlib.contextmanager
def cancellation_installed() -> Any:
    """Install `sq.CANCEL` for a test and always restore the handlers."""
    sq.CANCEL.install()
    try:
        yield sq.CANCEL
    finally:
        with contextlib.suppress(SystemExit):
            sq.CANCEL.release()


class TmpCase(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory(prefix="sq-unit-")
        self.tmp = pathlib.Path(self._td.name)
        self.addCleanup(self._td.cleanup)
        quiet = mock.patch.object(sq, "log", lambda _m: None)
        quiet.start()
        self.addCleanup(quiet.stop)

    def timeout_group(self) -> tuple[subprocess.Popen[bytes], subprocess.Popen[bytes]]:
        """Own both children so a delayed orphan reap by PID 1 cannot keep the group visible."""
        program = """
import os, signal, sys, time
group = int(sys.argv[1])
os.setpgid(0, group)
signal.signal(signal.SIGTERM, signal.SIG_IGN if group else signal.SIG_DFL)
print("ready", flush=True)
time.sleep(60)
"""

        def spawn(group: int) -> subprocess.Popen[bytes]:
            proc = subprocess.Popen([sys.executable, "-I", "-c", program, str(group)], stdout=subprocess.PIPE)
            self.addCleanup(proc.wait, timeout=2)
            self.addCleanup(proc.kill)
            with proc.stdout as ready:
                self.assertEqual(ready.readline(), b"ready\n")
            return proc

        leader = spawn(0)
        return leader, spawn(leader.pid)


# ---------------------------------------------------------------------------
# Pins and verified staging
# ---------------------------------------------------------------------------


def make_archive(binary: bytes, member: str = "sonobuoy", symlink: bool = False) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        lic = tarfile.TarInfo("LICENSE")
        lic.size = 3
        tf.addfile(lic, io.BytesIO(b"MIT"))
        info = tarfile.TarInfo(member)
        if symlink:
            info.type = tarfile.SYMTYPE
            info.linkname = "/bin/sh"
            tf.addfile(info)
        else:
            info.size = len(binary)
            info.mode = 0o755
            tf.addfile(info, io.BytesIO(binary))
    return buf.getvalue()


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class PinFileTests(unittest.TestCase):
    def setUp(self) -> None:
        self.versions = sq.load_json(sq.VERSIONS_FILE)
        self.skew = sq.load_json(sq.SKEW_VERSIONS)

    def test_committed_sonobuoy_pins_are_well_formed(self) -> None:
        spec = self.versions["sonobuoy"]
        self.assertRegex(spec["version"], r"^v0\.57\.\d+$")
        self.assertRegex(spec["checksums_sha256"], sq.SHA256_RE)
        for plat in ("linux/amd64", "linux/arm64"):
            pin = sq.sonobuoy_pin(self.versions, plat)
            self.assertEqual(pin.version, spec["version"])
            self.assertTrue(pin.url.startswith("https://github.com/vmware-tanzu/sonobuoy/releases/download/"))
            self.assertIn(f"sonobuoy_{spec['version'][1:]}_{plat.replace('/', '_')}.tar.gz", pin.url)
            self.assertRegex(pin.sha256, sq.SHA256_RE)
            self.assertRegex(pin.binary_sha256, sq.SHA256_RE)
            self.assertNotEqual(pin.sha256, pin.binary_sha256)
            self.assertEqual(pin.member, "sonobuoy")

    def test_committed_image_and_kubectl_pins(self) -> None:
        images = sq.image_pins(self.versions)
        self.assertTrue(images["conformance"].startswith("registry.k8s.io/conformance:v1.38.0@sha256:"))
        self.assertIn(f":{self.versions['sonobuoy']['version']}@sha256:", images["sonobuoy"])
        self.assertEqual(self.versions["kubernetes_version"], sq.K8S_VERSION)
        for plat in ("linux/amd64", "linux/arm64"):
            pin = sq.kubectl_pin(self.versions, self.skew, plat)
            self.assertEqual(pin.version, sq.K8S_VERSION)
            self.assertIsNone(pin.member)
            self.assertEqual(pin.sha256, pin.binary_sha256)

    def test_rejects_unpinned_platform_and_malformed_pins(self) -> None:
        with self.assertRaises(sq.GateError):
            sq.sonobuoy_pin(self.versions, "plan9/mips")
        bad = json.loads(json.dumps(self.versions))
        bad["sonobuoy"]["artifacts"]["linux/amd64"]["sha256"] = "not-a-hash"
        with self.assertRaises(sq.GateError):
            sq.sonobuoy_pin(bad, "linux/amd64")
        bad = json.loads(json.dumps(self.versions))
        bad["sonobuoy"]["artifacts"]["linux/amd64"]["url"] = "http://example.invalid/sonobuoy.tgz"
        with self.assertRaises(sq.GateError):
            sq.sonobuoy_pin(bad, "linux/amd64")
        bad = json.loads(json.dumps(self.versions))
        bad["images"]["conformance"] = "registry.k8s.io/conformance:v1.38.0"
        with self.assertRaisesRegex(sq.GateError, "sha256"):
            sq.image_pins(bad)
        bad = json.loads(json.dumps(self.versions))
        bad["kubectl"]["version"] = "v1.36.0"
        with self.assertRaisesRegex(sq.GateError, "drift"):
            sq.kubectl_pin(bad, self.skew, "linux/amd64")


class StagingTests(TmpCase):
    BINARY = b"#!/bin/sh\necho v0.57.5\n"

    def setUp(self) -> None:
        super().setUp()
        self.archive = make_archive(self.BINARY)
        self.pin = sq.ToolPin("sonobuoy", "v0.57.5", "https://example.invalid/v0.57.5/sonobuoy_0.57.5_linux_amd64.tar.gz",
                              sha(self.archive), "sonobuoy", sha(self.BINARY))
        self.cache = self.tmp / "cache"
        self.fetches: list[str] = []
        self.payload = self.archive

    def fetch(self, url: str, dest: pathlib.Path) -> None:
        self.fetches.append(url)
        dest.write_bytes(self.payload)

    def stage(self, pin: sq.ToolPin | None = None) -> tuple[pathlib.Path, dict[str, Any]]:
        stage = self.tmp / f"stage{len(list(self.tmp.glob('stage*')))}"
        stage.mkdir(mode=0o700)
        return sq.stage_verified_binary(self.cache, stage, pin or self.pin, self.fetch)

    def test_verified_archive_is_staged_private_and_cached(self) -> None:
        binary, meta = self.stage()
        self.assertEqual(binary.read_bytes(), self.BINARY)
        self.assertEqual(stat.S_IMODE(binary.stat().st_mode), 0o700)
        self.assertEqual(meta["archive_sha256"], self.pin.sha256)
        self.assertEqual(meta["binary_sha256"], self.pin.binary_sha256)
        self.assertEqual(len(self.fetches), 1)
        self.assertFalse(list(binary.parent.glob(".*artifact")), "staged archive copy must be removed")
        self.stage()
        self.assertEqual(len(self.fetches), 1, "a verified cache hit must not re-download")

    def test_mismatched_download_sha256_is_rejected(self) -> None:
        self.payload = make_archive(b"evil")
        with self.assertRaisesRegex(sq.GateError, "SHA-256 mismatch"):
            self.stage()
        self.assertFalse(sq.cached_artifact_path(self.cache, self.pin).exists(), "bad download must not enter the cache")
        self.assertFalse(any(p.name == "sonobuoy" for p in self.tmp.rglob("stage*/*")))

    def test_tampered_cache_is_redownloaded_never_trusted(self) -> None:
        self.stage()
        sq.cached_artifact_path(self.cache, self.pin).write_bytes(make_archive(b"tampered"))
        binary, _ = self.stage()
        self.assertEqual(len(self.fetches), 2)
        self.assertEqual(binary.read_bytes(), self.BINARY)

    def test_cache_swapped_after_verification_is_caught_on_staged_copy(self) -> None:
        swapped = self.tmp / "swapped.tar.gz"
        swapped.write_bytes(make_archive(b"evil"))
        with mock.patch.object(sq, "ensure_cached_artifact", return_value=swapped):
            with self.assertRaisesRegex(sq.GateError, "staged artifact SHA-256"):
                self.stage()
        self.assertFalse(any(p.name == "sonobuoy" for p in self.tmp.rglob("stage*/*")))

    def test_binary_sha256_mismatch_is_rejected(self) -> None:
        pin = sq.ToolPin(**{**self.pin.__dict__, "binary_sha256": "0" * 64})
        with self.assertRaisesRegex(sq.GateError, "binary SHA-256"):
            self.stage(pin)
        self.assertFalse(any(p.name == "sonobuoy" for p in self.tmp.rglob("stage*/*")))

    def test_missing_or_non_regular_member_is_rejected(self) -> None:
        for archive in (make_archive(self.BINARY, member="other"), make_archive(b"", symlink=True)):
            self.payload = archive
            pin = sq.ToolPin(**{**self.pin.__dict__, "sha256": sha(archive)})
            with self.assertRaises(sq.GateError):
                self.stage(pin)

    def test_raw_binary_pin(self) -> None:
        raw = b"\x7fELF-kubectl"
        self.payload = raw
        pin = sq.ToolPin("kubectl", "v1.37.3", "https://example.invalid/v1.37.3/kubectl", sha(raw), None, sha(raw))
        binary, meta = self.stage(pin)
        self.assertEqual(binary.name, "kubectl")
        self.assertEqual(binary.read_bytes(), raw)
        self.assertEqual(meta["binary_sha256"], sha(raw))

    def test_private_dir_rejects_unsafe_dirs(self) -> None:
        loose = self.tmp / "loose"
        loose.mkdir()
        loose.chmod(0o777)
        with self.assertRaisesRegex(sq.GateError, "writable"):
            sq.ensure_private_dir(loose)
        link = self.tmp / "link"
        link.symlink_to(self.tmp / "elsewhere")
        (self.tmp / "elsewhere").mkdir()
        with self.assertRaisesRegex(sq.GateError, "symlink"):
            sq.ensure_private_dir(link)
        with self.assertRaisesRegex(sq.GateError, "untrusted uid"):
            sq.ensure_private_dir(self.tmp / "fresh", uids=frozenset({os.geteuid() + 12345}))


# ---------------------------------------------------------------------------
# Server identity and cluster
# ---------------------------------------------------------------------------


class IdentityTests(unittest.TestCase):
    def test_rustkube_is_accepted(self) -> None:
        info = sq.verify_server_identity(RUSTKUBE_VERSION, allow_control=False)
        self.assertEqual(info["identity"], "rustkube")
        self.assertEqual(info["serverVersion"]["gitVersion"], "v1.38.0")

    def test_non_rustkube_rejected_without_allow_control(self) -> None:
        with self.assertRaisesRegex(sq.GateError, "non-RustKube"):
            sq.verify_server_identity(K3S_VERSION, allow_control=False)
        self.assertEqual(sq.verify_server_identity(K3S_VERSION, allow_control=True)["identity"], "control")

    def test_partial_identity_is_not_rustkube(self) -> None:
        for patch in ({"compiler": "gc"}, {"gitCommit": "abc123"}, {"gitCommit": None, "compiler": None}):
            doc = {"serverVersion": {**RUSTKUBE_VERSION["serverVersion"], **patch}}
            with self.assertRaises(sq.GateError):
                sq.verify_server_identity(doc, allow_control=False)

    def test_missing_server_version_and_wrong_minor(self) -> None:
        with self.assertRaisesRegex(sq.GateError, "serverVersion"):
            sq.verify_server_identity({"clientVersion": {}}, allow_control=True)
        doc = {"serverVersion": {**RUSTKUBE_VERSION["serverVersion"], "minor": "36"}}
        with self.assertRaisesRegex(sq.GateError, "1.36"):
            sq.verify_server_identity(doc, allow_control=False)

    def test_node_summary_and_judgement(self) -> None:
        two = sq.summarize_nodes({"items": [node("a"), node("b")]})
        self.assertEqual((two["node_count"], two["ready_count"]), (2, 2))
        self.assertEqual(sq.judge_cluster(two, 2), [])
        self.assertTrue(sq.judge_cluster(two, 1))
        self.assertTrue(sq.judge_cluster(sq.summarize_nodes({"items": [node("a"), node("b", ready=False)]}), None))
        self.assertTrue(sq.judge_cluster(sq.summarize_nodes({"items": []}), None))


# ---------------------------------------------------------------------------
# JUnit, tarball and Sonobuoy output parsing
# ---------------------------------------------------------------------------


def junit_summary(cases: list[tuple[str, str, float, str]], **kw: Any) -> dict[str, Any]:
    return sq.summarize_junit([sq.parse_junit(junit_xml(cases, **kw), "junit_01.xml")])


class JunitTests(unittest.TestCase):
    def test_passing_quick_report(self) -> None:
        s = junit_summary(PASSING_CASES)
        self.assertEqual(sq.judge_junit(s), [])
        self.assertEqual((s["passed"], s["failed"], s["skipped"], s["specs_ran"]), (3, 0, 1, 1))
        self.assertEqual(s["conformance_passed"], [QUICK_TEST])
        self.assertIn({"name": QUICK_TEST, "status": "passed", "time_s": 12.25}, s["tests"])
        self.assertNotIn("[sig-apps] Deployment should do things [Conformance]", [t["name"] for t in s["tests"]])

    def test_empty_zero_test_report_is_rejected(self) -> None:
        only_suite_nodes = [c for c in PASSING_CASES if c[0].startswith("[Synchronized")]
        failures = sq.judge_junit(junit_summary(only_suite_nodes))
        self.assertTrue(any("0 specs ran" in f for f in failures), failures)
        all_skipped = [("[SynchronizedBeforeSuite]", "passed", 1, ""), (QUICK_TEST, "skipped", 0, "<skipped/>")]
        self.assertTrue(any("0 specs ran" in f for f in sq.judge_junit(junit_summary(all_skipped))))
        self.assertTrue(any("0 specs ran" in f for f in sq.judge_junit(junit_summary([]))))

    def test_one_failed_test_is_rejected(self) -> None:
        cases = PASSING_CASES + [("[sig-node] Pods should fail [Conformance]", "failed", 3.0, '<failure message="boom">trace</failure>')]
        s = junit_summary(cases)
        self.assertEqual(s["failed"], 1)
        self.assertEqual(s["failed_tests"][0]["message"], "boom")
        self.assertTrue(any("1 failed test" in f for f in sq.judge_junit(s)))

    def test_failure_child_or_unknown_status_beats_passed_attribute(self) -> None:
        for cases in ([(QUICK_TEST, "passed", 1, '<failure message="x"/>')], [(QUICK_TEST, "weird", 1, "")],
                      [(QUICK_TEST, "timedout", 1, "")], [(QUICK_TEST, "passed", 1, "<error/>")]):
            s = junit_summary(cases)
            self.assertEqual(s["failed"], 1, cases)
            self.assertTrue(sq.judge_junit(s))

    def test_suite_attribute_failures_and_missing_conformance(self) -> None:
        self.assertTrue(any("<testsuite>" in f for f in sq.judge_junit(junit_summary(PASSING_CASES, suite_failures=1))))
        plain = [("[sig-node] something unrelated", "passed", 1, "")]
        failures = sq.judge_junit(junit_summary(plain))
        self.assertTrue(any("[Conformance]" in f for f in failures))
        self.assertTrue(any("focus" in f for f in failures))

    def test_doctype_and_malformed_xml_are_refused(self) -> None:
        bomb = b'<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "aaaa">]><testsuites>&a;</testsuites>'
        with self.assertRaisesRegex(sq.GateError, "DOCTYPE"):
            sq.parse_junit(bomb, "j.xml")
        with self.assertRaisesRegex(sq.GateError, "malformed"):
            sq.parse_junit(b"<testsuites><testsuite>", "j.xml")
        with self.assertRaisesRegex(sq.GateError, "root"):
            sq.parse_junit(b"<html/>", "j.xml")

    def test_no_junit_file_is_rejected(self) -> None:
        self.assertTrue(any("no e2e JUnit" in f for f in sq.judge_junit(sq.summarize_junit([]))))


class TarballTests(TmpCase):
    def test_reads_junit_from_tarball(self) -> None:
        tb = make_tarball(self.tmp / "r.tar.gz", results_members(junit_xml(PASSING_CASES)))
        got = sq.inspect_results_tarball(tb)
        self.assertEqual(got["plugins"], ["e2e", "systemd-logs"])
        self.assertEqual(len(got["junit"]), 1)
        self.assertEqual(sq.judge_junit(sq.summarize_junit(got["junit"])), [])

    def test_dot_slash_prefixed_members(self) -> None:
        tb = make_tarball(self.tmp / "r.tar.gz", results_members(junit_xml(PASSING_CASES)), prefix="./")
        self.assertEqual(len(sq.inspect_results_tarball(tb)["junit"]), 1)

    def test_missing_e2e_plugin_results(self) -> None:
        tb = make_tarball(self.tmp / "r.tar.gz", results_members(None))
        got = sq.inspect_results_tarball(tb)
        self.assertNotIn("e2e", got["plugins"])
        self.assertTrue(any("no e2e JUnit" in f for f in sq.judge_junit(sq.summarize_junit(got["junit"]))))

    def test_symlinked_junit_member_is_refused(self) -> None:
        tb = make_tarball(self.tmp / "r.tar.gz", results_members(None), symlinks={"plugins/e2e/results/global/junit_01.xml": "/etc/passwd"})
        with self.assertRaisesRegex(sq.GateError, "non-regular"):
            sq.inspect_results_tarball(tb)

    def test_corrupt_tarball(self) -> None:
        bad = self.tmp / "bad.tar.gz"
        bad.write_bytes(gzip.compress(b"not a tar") [:20])
        with self.assertRaisesRegex(sq.GateError, "cannot read results tarball"):
            sq.inspect_results_tarball(bad)


class SonobuoyOutputTests(unittest.TestCase):
    # Verbatim shapes printed by the pinned sonobuoy v0.57.5 `results` command.
    REPORT = "Plugin: e2e\nStatus: passed\nTotal: 3\nPassed: 2\nFailed: 0\nSkipped: 1\n\nRun Details:\nAPI Server version: v1.38.0\nPlugin: bogus\n"
    DETAILED = (
        '{"name":"[SynchronizedBeforeSuite]","status":"passed","meta":{"path":"e2e|junit_01.xml"},"details":{"time":1}}\n'
        '{"name":"' + QUICK_TEST.replace('"', '\\"') + '","status":"passed","meta":{"path":"e2e|junit_01.xml"},"details":{"time":12.25}}\n'
        '{"name":"[sig-apps] Foo should bar","status":"skipped","meta":{"path":"e2e|junit_01.xml"}}\n'
    )

    def test_parse_report(self) -> None:
        self.assertEqual(sq.parse_results_report(self.REPORT), {"e2e": {"status": "passed", "total": 3, "passed": 2, "failed": 0, "skipped": 1}})

    def test_parse_detailed(self) -> None:
        d = sq.parse_results_detailed(self.DETAILED)
        self.assertEqual((d["items"], d["passed"], d["failed"], d["skipped"]), (3, 2, 0, 1))
        self.assertIn(QUICK_TEST, d["passed_names"])
        d = sq.parse_results_detailed(self.DETAILED + '{"name":"x","status":"failed"}\n{"name":"y","status":""}\n')
        self.assertEqual(d["failed"], 2)
        with self.assertRaisesRegex(sq.GateError, "not JSON"):
            sq.parse_results_detailed("level=error msg=boom\n")

    def status(self, **kw: Any) -> dict[str, Any]:
        doc = {
            "status": "complete",
            "plugins": [
                {"plugin": "e2e", "node": "global", "status": "complete", "result-status": "passed", "result-counts": {"passed": 2, "skipped": 1}},
                {"plugin": "systemd-logs", "node": "a", "status": "complete", "result-status": "passed", "result-counts": {"passed": 1}},
            ],
        }
        doc.update(kw)
        return sq.summarize_status(doc)

    def test_judge_status(self) -> None:
        inv = ["a", "b"]
        self.assertEqual(sq.judge_status(self.status(), inv), [])
        self.assertTrue(sq.judge_status(self.status(status="running"), inv))
        no_e2e = self.status(plugins=[{"plugin": "systemd-logs", "node": "a", "status": "complete", "result-status": "passed", "result-counts": {"passed": 1}}])
        self.assertTrue(any("no e2e plugin" in f for f in sq.judge_status(no_e2e, inv)))
        e2e_failed = self.status(plugins=[{"plugin": "e2e", "node": "global", "status": "complete", "result-status": "failed"},
                                          {"plugin": "systemd-logs", "node": "a", "status": "complete", "result-status": "passed"}])
        self.assertTrue(sq.judge_status(e2e_failed, inv))
        no_ds = self.status(plugins=[{"plugin": "e2e", "node": "global", "status": "complete", "result-status": "passed"}])
        self.assertTrue(any("DaemonSet" in f for f in sq.judge_status(no_ds, inv)))
        ds_failed = self.status(plugins=[{"plugin": "e2e", "node": "global", "status": "complete", "result-status": "passed"},
                                         {"plugin": "systemd-logs", "node": "b", "status": "failed", "result-status": ""}])
        self.assertTrue(any("systemd-logs" in f for f in sq.judge_status(ds_failed, inv)))

    def crosscheck_ev(self) -> dict[str, Any]:
        return {
            "results_report": {"e2e": {"status": "passed", "total": 4, "passed": 3, "failed": 0, "skipped": 1}},
            "results_detailed": sq.parse_results_detailed(detailed_text([(c[0], c[1]) for c in PASSING_CASES])),
            "junit": junit_summary(PASSING_CASES),
            "results_tarball": {"sha256": "a" * 64},
            "status": {"tar_info": {"sha256": "a" * 64}},
        }

    def test_crosscheck(self) -> None:
        ev = self.crosscheck_ev()
        self.assertEqual(sq.judge_crosscheck(ev), [])
        bad = json.loads(json.dumps(ev))
        bad["results_report"]["e2e"]["passed"] = 2
        self.assertTrue(any("disagree" in f for f in sq.judge_crosscheck(bad)))
        bad = json.loads(json.dumps(ev))
        bad["status"]["tar_info"]["sha256"] = "b" * 64
        self.assertTrue(any("tar-info" in f for f in sq.judge_crosscheck(bad)))
        bad = json.loads(json.dumps(ev))
        bad["results_detailed"] = sq.parse_results_detailed(detailed_text([("[SynchronizedBeforeSuite]", "passed")]))
        self.assertTrue(any("missing from detailed" in f for f in sq.judge_crosscheck(bad)))
        bad = json.loads(json.dumps(ev))
        del bad["results_report"]["e2e"]
        self.assertTrue(any("no e2e plugin" in f for f in sq.judge_crosscheck(bad)))


# ---------------------------------------------------------------------------
# End-to-end gate flow against fake sonobuoy/kubectl
# ---------------------------------------------------------------------------


class GateFlowTests(TmpCase):
    def test_passing_run(self) -> None:
        fc = FakeCluster(self.tmp)
        rep = fc.run()
        self.assertEqual(rep["verdict"], "PASS", rep["failures"])
        # Astra R6 P1-2: a valid single-node smoke PASS never counts for the 2-node gate.
        self.assertIs(rep["counts_for_gate"], False)
        self.assertTrue(any("single-node smoke run" in x for x in rep["gate_exclusions"]), rep["gate_exclusions"])
        self.assertEqual(rep["server"]["identity"], "rustkube")
        self.assertEqual(rep["cluster"]["node_count"], 1)
        self.assertEqual(rep["sonobuoy_cli_version"], "v0.57.5")
        self.assertEqual(rep["junit"]["conformance_passed"], [QUICK_TEST])
        self.assertIn({"name": QUICK_TEST, "status": "passed", "time_s": 12.25}, rep["junit"]["tests"])
        self.assertTrue(rep["teardown"]["verified"])
        self.assertEqual(fc.sonobuoy_cmds(), ["version", "run", "status", "retrieve", "results", "results"])
        run_args = fc.calls("sonobuoy")[1]
        for flag in (["--mode", "quick"], ["--kubernetes-version", "v1.38.0"], ["--kube-conformance-image", fc.tools.images["conformance"]],
                     ["--sonobuoy-image", fc.tools.images["sonobuoy"]], ["--systemd-logs-image", fc.tools.images["systemd_logs"]]):
            i = run_args.index(flag[0])
            self.assertEqual(run_args[i:i + 2], flag)
        self.assertIn("--wait=60", run_args)
        # --kubeconfig is a shared cluster: never `sonobuoy delete`, only UID-preconditioned raw DELETEs.
        self.assertEqual(fc.raw_deletes()[-1], "/api/v1/namespaces/sonobuoy")  # R7 P1-2: RBAC revoked first
        body = json.loads((self.tmp / "work" / "delete-options-0.json").read_text())
        self.assertEqual(body, {"apiVersion": "v1", "kind": "DeleteOptions", "preconditions": {"uid": "uid-ours-1234"}})
        self.assertNotIn(str(fc.kubeconfig), json.dumps(rep), "report must not carry the local kubeconfig path")

    def test_two_node_cluster_with_expect_nodes(self) -> None:
        fc = FakeCluster(self.tmp, nodes=[node("node-a"), node("node-b")])
        fc.scenario["status"]["plugins"].append(
            {"plugin": "systemd-logs", "node": "node-b", "status": "complete", "result-status": "passed", "result-counts": {"passed": 1}})
        fc.save()
        rep = fc.run(expect_nodes=2)
        self.assertEqual(rep["verdict"], "PASS", rep["failures"])
        one_node = FakeCluster(pathlib.Path(tempfile.mkdtemp(dir=self.tmp)))
        self.assertEqual(one_node.run(expect_nodes=2)["verdict"], "FAIL")

    def test_run_failure_still_tears_down(self) -> None:
        fc = FakeCluster(self.tmp, run_rc=1)
        rep = fc.run()
        self.assertEqual(rep["verdict"], "FAIL")
        self.assertIn("/api/v1/namespaces/sonobuoy", fc.raw_deletes())
        self.assertTrue(rep["teardown"]["verified"])

    def test_error_mid_flow_still_tears_down(self) -> None:
        for override in ({"tarball": None}, {"status": "not json"}):
            with self.subTest(override=override):
                tmp = pathlib.Path(tempfile.mkdtemp(dir=self.tmp))
                fc = FakeCluster(tmp, **override)
                rep = fc.run()
                self.assertEqual(rep["verdict"], "FAIL")
                self.assertEqual(fc.raw_deletes()[-1], "/api/v1/namespaces/sonobuoy")  # R7 P1-2: RBAC revoked first
                self.assertTrue(rep["teardown"]["verified"])

    def test_unexpected_exception_still_tears_down(self) -> None:
        fc = FakeCluster(self.tmp)
        with mock.patch.object(sq, "parse_results_report", side_effect=RuntimeError("parser crashed")):
            with self.assertRaisesRegex(RuntimeError, "parser crashed"):
                fc.run()
        self.assertEqual(fc.raw_deletes()[-1], "/api/v1/namespaces/sonobuoy")  # R7 P1-2: RBAC revoked first

    def test_sigterm_during_run_still_tears_down(self) -> None:
        fc = FakeCluster(self.tmp, run_signal_parent=True)
        with cancellation_installed():
            with self.assertRaises(SystemExit) as cm:
                fc.run()
        self.assertEqual(cm.exception.code, 128 + signal.SIGTERM)
        self.assertEqual(fc.raw_deletes()[-1], "/api/v1/namespaces/sonobuoy")  # R7 P1-2: RBAC revoked first

    def test_failed_delete_and_leaks_fail_the_gate(self) -> None:
        fc = FakeCluster(self.tmp, ns_delete_rc=1)
        rep = fc.run()
        self.assertEqual(rep["verdict"], "FAIL")
        self.assertFalse(rep["teardown"]["verified"])
        self.assertTrue(any("delete" in f for f in rep["failures"]))
        tmp = pathlib.Path(tempfile.mkdtemp(dir=self.tmp))
        fc = FakeCluster(tmp, leak_ns=True, leak_crd="sonobuoyruns.example.io")
        rep = fc.run()
        self.assertEqual(rep["verdict"], "FAIL")
        self.assertIn("namespace: namespace/sonobuoy", rep["teardown"]["leftovers"])
        self.assertTrue(any("crds" in x for x in rep["teardown"]["leftovers"]))

    def test_preexisting_sonobuoy_state_is_refused_without_deleting(self) -> None:
        for state in ({"ns": True}, {"e2e_ns": ["namespace/pods-1"]}, {"rbac": ["clusterrole.rbac.authorization.k8s.io/sonobuoy-x"]},
                      {"crds": ["customresourcedefinition.apiextensions.k8s.io/sonobuoyfoo.example.io"]}):
            with self.subTest(state=state):
                fc = FakeCluster(pathlib.Path(tempfile.mkdtemp(dir=self.tmp)))
                fc.set_state(**state)
                rep = fc.run()
                self.assertEqual(rep["verdict"], "FAIL")
                self.assertTrue(any("not ours" in f for f in rep["failures"]), rep["failures"])
                self.assertNotIn("run", fc.sonobuoy_cmds())
                self.assertNotIn("delete", fc.sonobuoy_cmds())
                after = json.loads(fc.state_path.read_text())
                for key, value in state.items():
                    self.assertEqual(after[key], value, "foreign state must be left alone")

    def test_non_rustkube_control_plane(self) -> None:
        fc = FakeCluster(self.tmp, version=K3S_VERSION)
        rep = fc.run()
        self.assertEqual(rep["verdict"], "FAIL")
        self.assertNotIn("run", fc.sonobuoy_cmds())
        self.assertTrue(any("non-RustKube" in f for f in rep["failures"]))
        tmp = pathlib.Path(tempfile.mkdtemp(dir=self.tmp))
        fc = FakeCluster(tmp, version=K3S_VERSION)
        rep = fc.run(allow_control=True)
        self.assertEqual(rep["verdict"], "PASS", rep["failures"])
        self.assertEqual(rep["server"]["identity"], "control")
        self.assertFalse(rep["counts_for_gate"])

    def test_unreachable_server(self) -> None:
        fc = FakeCluster(self.tmp, version=None)
        rep = fc.run()
        self.assertEqual(rep["verdict"], "FAIL")
        self.assertNotIn("run", fc.sonobuoy_cmds())

    def test_zero_test_and_failed_test_tarballs_fail(self) -> None:
        empty = junit_xml([("[SynchronizedBeforeSuite]", "passed", 1, "")])
        failed = junit_xml(PASSING_CASES + [("[sig-x] y [Conformance]", "failed", 1, '<failure message="f"/>')])
        for name, junit in (("empty", empty), ("failed", failed)):
            with self.subTest(name):
                tmp = pathlib.Path(tempfile.mkdtemp(dir=self.tmp))
                rep = FakeCluster(tmp, junit=junit).run()
                self.assertEqual(rep["verdict"], "FAIL")
                self.assertEqual(rep["counts_for_gate"], False)

    def test_missing_e2e_plugin_fails(self) -> None:
        fc = FakeCluster(self.tmp, junit=None)
        fc.scenario["status"]["plugins"] = [p for p in fc.scenario["status"]["plugins"] if p["plugin"] != "e2e"]
        fc.scenario["report"] = ""
        fc.scenario["detailed"] = ""
        fc.save()
        rep = fc.run()
        self.assertEqual(rep["verdict"], "FAIL")
        joined = " ".join(rep["failures"])
        for needle in ("no e2e plugin", "no e2e JUnit", "listed no items"):
            self.assertIn(needle, joined)


# ---------------------------------------------------------------------------
# CLI, run_local, remote staging
# ---------------------------------------------------------------------------


class CliTests(TmpCase):
    def test_usage_errors(self) -> None:
        with contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as cm:
                sq.main([])
            self.assertEqual(cm.exception.code, 2)
            self.assertEqual(sq.main(["--node-local"]), 2)
            self.assertEqual(sq.main(["--ssh-host", "h", "--bin-dir", "b", "--allow-control"]), 2)
            self.assertEqual(sq.main(["--kubeconfig", str(self.tmp / "missing")]), 2)
            self.assertEqual(sq.main(["--kubeconfig", __file__, "--run-wait-minutes", "0"]), 2)

    def run_main(self, fc: FakeCluster, *extra: str) -> tuple[int, dict[str, Any]]:
        out = self.tmp / "report.json"
        work = self.tmp / "workbase"

        def fake_resolve(cache: pathlib.Path, stage: pathlib.Path, kubeconfig: pathlib.Path) -> Any:
            self.assertEqual(kubeconfig, fc.kubeconfig.resolve())
            return fc.tools, {"sonobuoy": {"version": "v0.57.5", "binary_sha256": "d" * 64}}

        with mock.patch.object(sq, "resolve_tools", fake_resolve), mock.patch.dict(os.environ, {"FAKE_SCENARIO": str(fc.scenario_path)}), \
                contextlib.redirect_stdout(io.StringIO()) as stdout:
            rc = sq.main(["--kubeconfig", str(fc.kubeconfig), "--work-dir", str(work), "--teardown-timeout", "2",
                          "--report-out", str(out), *extra])
        report = json.loads(out.read_text())
        self.assertEqual(json.loads(stdout.getvalue()), report)
        self.assertEqual(list(work.iterdir()), [], "per-run work dir must be removed")
        return rc, report

    def test_main_pass_writes_report(self) -> None:
        fc = FakeCluster(self.tmp)
        results = self.tmp / "results.tar.gz"
        rc, rep = self.run_main(fc, "--results-out", str(results))
        self.assertEqual((rc, rep["verdict"], rep["mode"]), (0, "PASS", "kubeconfig"))
        self.assertEqual(rep["sonobuoy"]["version"], "v0.57.5")
        self.assertEqual(hashlib.sha256(results.read_bytes()).hexdigest(), rep["results_tarball"]["sha256"])
        for key in ("server", "cluster", "junit", "teardown", "failures", "started_at", "duration_s"):
            self.assertIn(key, rep)

    def test_main_fail_exit_code(self) -> None:
        rc, rep = self.run_main(FakeCluster(self.tmp, run_rc=3))
        self.assertEqual((rc, rep["verdict"]), (1, "FAIL"))

    def test_remote_script_and_host_validation(self) -> None:
        args = sq.parse_args(["--ssh-host", "node", "--bin-dir", "bin", "--remote-cache-dir", "/var/cache/x y"])
        script = sq.remote_script(args)
        self.assertIn("mktemp -d", script)
        self.assertIn("trap", script)
        self.assertIn('sudo -n python3 -I -B "$d/tools/sonobuoy-quick/test_sonobuoy_quick.py" --node-local', script)
        self.assertIn('--bin-dir "$d"/bin', script)
        self.assertIn("'/var/cache/x y'", script)
        for bad in ("-oProxyCommand=evil", "a b", "a;b", ""):
            with self.assertRaises(sq.GateError):
                sq.validate_ssh_host(bad)
        self.assertEqual(sq.validate_ssh_host("user@node-1"), "user@node-1")

    def test_stage_tar_layout(self) -> None:
        bindir = self.tmp / "bin"
        bindir.mkdir()
        for b in sq.REQUIRED_BINS:
            (bindir / b).write_bytes(b"x")
        buf = io.BytesIO()
        sq.write_stage_tar(buf, sq.stage_files(bindir))
        buf.seek(0)
        with tarfile.open(fileobj=buf) as tf:
            members = {m.name: m for m in tf.getmembers()}
        self.assertIn("tools/sonobuoy-quick/test_sonobuoy_quick.py", members)
        self.assertIn("tools/coredns-stock/test_coredns_stock.py", members)
        self.assertIn("tools/kubectl-skew-harness/versions.json", members)
        self.assertEqual(stat.S_IMODE(members["bin/rustkube"].mode), 0o700)
        self.assertTrue(all(m.uid == 0 and m.isfile() for m in members.values()))

    def test_server_argv_and_coredns_helpers(self) -> None:
        run = {"data_dir": "/d", "api_port": 1, "metrics_port": 2, "node_ip": "192.0.2.1", "cluster_dns": "10.96.0.10",
               "cluster_domain": "cluster.local", "rt_dir": pathlib.Path("/r"), "cg_parent": "/c", "cni_conf_dir": "/n", "cni_bin_dir": "/b"}
        argv = sq.server_argv(pathlib.Path("/bin-dir"), run)
        self.assertEqual(argv[:4], ["/bin-dir/rustkube", "server", "--single-node", "--spawn-runtime"])
        self.assertIn("--runtime-bin-dir", argv)
        cd = sq.load_coredns_gate()
        for name in ("ensure_cni_plugins", "write_cni_config", "build_coredns_manifests", "KubeClient", "wait_until", "pick_free_port",
                     "detect_host_ipv4", "nft_table_exists", "record_nft_teardown", "FatalVerificationError", "DEFAULT_COREDNS_IMAGE"):
            self.assertTrue(hasattr(cd, name), name)
        self.assertRegex(cd.DEFAULT_COREDNS_IMAGE, sq.DIGEST_IMAGE_RE)


# ---------------------------------------------------------------------------
# Astra R1 P1 blockers: ownership, DaemonSet, cross-check, mounts, host, ssh
# ---------------------------------------------------------------------------


class NamespaceOwnershipTests(TmpCase):
    """P1-1: `sonobuoy delete --all` only after proving the namespace is ours."""

    def state(self, fc: FakeCluster) -> dict[str, Any]:
        return json.loads(fc.state_path.read_text())

    def test_claim_precedes_run_and_ownership_is_reverified_before_delete(self) -> None:
        fc = FakeCluster(self.tmp)
        rep = fc.run()
        self.assertEqual(rep["verdict"], "PASS", rep["failures"])
        self.assertRegex(rep["namespace_owner"]["run_id"], r"^[0-9a-f]{24}$")
        self.assertEqual(rep["namespace_owner"]["uid"], "uid-ours-1234")
        self.assertTrue(rep["teardown"]["ownership_verified"])
        self.assertIn("--skip-preflight", fc.calls("sonobuoy")[1])
        rows = [json.loads(x) for x in fc.log_path.read_text().splitlines()]
        seq = [(r["tool"], r["args"][2] if r["tool"] == "kubectl" else r["args"][0]) for r in rows]
        i_create = seq.index(("kubectl", "create"))
        i_run = seq.index(("sonobuoy", "run"))
        i_delete = seq.index(("kubectl", "delete"))
        self.assertLess(i_create, i_run, "namespace must be claimed BEFORE sonobuoy run")
        gets = [i for i, r in enumerate(rows) if r["tool"] == "kubectl" and r["args"][2:4] == ["get", "namespace"] and "json" in r["args"]]
        self.assertTrue(any(i_run < i < i_delete for i in gets), "ownership must be re-read between run and delete")
        manifest = json.loads((self.tmp / "work" / "sonobuoy-namespace.json").read_text())
        rid = rep["namespace_owner"]["run_id"]
        self.assertEqual(manifest["metadata"]["labels"][sq.RUN_ID_KEY], rid)
        self.assertEqual(manifest["metadata"]["annotations"][sq.RUN_ID_KEY], rid)

    def test_run_ids_are_unique(self) -> None:
        ids = {sq.new_run_id() for _ in range(64)}
        self.assertEqual(len(ids), 64)
        self.assertTrue(all(sq.RUN_ID_RE.match(i) for i in ids))

    def test_losing_the_create_race_never_runs_or_deletes(self) -> None:
        fc = FakeCluster(self.tmp, race_create=True)  # preflight clean, then the other run creates first
        rep = fc.run()
        self.assertEqual(rep["verdict"], "FAIL")
        self.assertFalse(rep["counts_for_gate"])
        self.assertTrue(any("AlreadyExists" in f and "nothing deleted" in f for f in rep["failures"]), rep["failures"])
        self.assertNotIn("run", fc.sonobuoy_cmds())
        self.assertNotIn("delete", fc.sonobuoy_cmds())
        self.assertEqual(self.state(fc)["ns"]["uid"], "uid-foreign", "the winning run's namespace must survive")

    def test_ambiguous_create_error_never_runs_or_deletes(self) -> None:
        fc = FakeCluster(self.tmp, create_rc=1)
        rep = fc.run()
        self.assertEqual(rep["verdict"], "FAIL")
        self.assertTrue(any("ownership unproven" in f for f in rep["failures"]), rep["failures"])
        self.assertNotIn("run", fc.sonobuoy_cmds())
        self.assertNotIn("delete", fc.sonobuoy_cmds())

    def test_namespace_not_ours_at_teardown_skips_delete(self) -> None:
        for override, needle in (({"replace_ns": True}, "not ours"), ({"strip_annotation": True}, "not ours"),
                                 ({"drop_ns": True}, "NotFound"), ({"ns_get_rc": 1}, "cannot read")):
            with self.subTest(override=override):
                fc = FakeCluster(pathlib.Path(tempfile.mkdtemp(dir=self.tmp)), **override)
                rep = fc.run(teardown_timeout_s=0.2)
                self.assertEqual(rep["verdict"], "FAIL")
                self.assertFalse(rep["counts_for_gate"])
                self.assertIn("run", fc.sonobuoy_cmds())
                self.assertNotIn("delete", fc.sonobuoy_cmds(), "delete --all must not run without proven ownership")
                self.assertFalse(rep["teardown"]["ownership_verified"])
                self.assertFalse(rep["teardown"]["delete_invoked"])
                self.assertIn(needle, rep["teardown"]["delete_skipped"])
                self.assertTrue(any("ownership" in f and "namespace was not deleted" in f for f in rep["failures"]), rep["failures"])
                if "replace_ns" in override:
                    self.assertEqual(self.state(fc)["ns"]["uid"], "uid-other-run", "the other run's namespace must survive")

    def test_verify_owner_requires_uid_and_token(self) -> None:
        fc = FakeCluster(self.tmp)
        fc.set_state(ns={"uid": "u1", "annotations": {sq.RUN_ID_KEY: "a" * 24}})
        with mock.patch.dict(os.environ, {"FAKE_SCENARIO": str(fc.scenario_path)}):
            self.assertTrue(sq.verify_namespace_owner(fc.tools, {"uid": "u1", "run_id": "a" * 24})[0])
            self.assertFalse(sq.verify_namespace_owner(fc.tools, {"uid": "u2", "run_id": "a" * 24})[0])
            self.assertFalse(sq.verify_namespace_owner(fc.tools, {"uid": "u1", "run_id": "b" * 24})[0])
            self.assertFalse(sq.verify_namespace_owner(fc.tools, None)[0])
            self.assertFalse(sq.verify_namespace_owner(fc.tools, {"uid": None, "run_id": "a" * 24})[0])

    def test_judge_teardown_rejects_unverified_ownership(self) -> None:
        ok = {"ownership_verified": True, "delete_invoked": True, "delete_ok": True, "verified": True}
        self.assertEqual(sq.judge_teardown(ok), [])
        for patch in ({"ownership_verified": False}, {"ownership_verified": None}):
            self.assertTrue(sq.judge_teardown({**ok, **patch}))


class DaemonSetStatusTests(unittest.TestCase):
    """P1-2: strict systemd-logs DaemonSet verification."""

    E2E = {"plugin": "e2e", "node": "global", "status": "complete", "result-status": "passed", "result-counts": {"passed": 3}}

    def judge(self, *ds: dict[str, Any], inv: tuple[str, ...] = ("node-a", "node-b"), expect: int | None = None) -> list[str]:
        doc = {"status": "complete", "plugins": [self.E2E, *[{"plugin": "systemd-logs", **d} for d in ds]]}
        return sq.judge_status(sq.summarize_status(doc), list(inv), expect)

    def good(self, node: str = "node-a") -> dict[str, Any]:
        return {"node": node, "status": "complete", "result-status": "passed", "result-counts": {"passed": 1}}

    def test_good_entries_pass(self) -> None:
        self.assertEqual(self.judge(self.good()), [])
        self.assertEqual(self.judge(self.good(), self.good("node-b"), expect=2), [])
        self.assertEqual(self.judge({"node": "node-a", "status": "complete", "result-status": "passed", "result-counts": {"passed": 1, "skipped": 0}}), [])

    def test_astra_r1_case_empty_node_timeout_failed_is_rejected(self) -> None:
        f = self.judge({"node": "", "status": "complete", "result-status": "timeout", "result-counts": {"failed": 1}})
        self.assertTrue(any("no node name" in x for x in f), f)
        self.assertTrue(any("timeout" in x for x in f), f)
        self.assertTrue(any("failed=1" in x for x in f), f)

    def test_each_defect_alone_is_rejected(self) -> None:
        g = self.good()
        cases = {
            "empty node": {**g, "node": ""},
            "missing node": {k: v for k, v in g.items() if k != "node"},
            "unknown node": {**g, "node": "ghost"},
            "timeout": {**g, "result-status": "timeout"},
            "failed": {**g, "result-status": "failed"},
            "unknown": {**g, "result-status": "unknown"},
            "empty result": {**g, "result-status": ""},
            "not complete": {**g, "status": "running"},
            "failed count": {**g, "result-counts": {"passed": 1, "failed": 1}},
            "errors count": {**g, "result-counts": {"passed": 1, "errors": 2}},
            "malformed counts": {**g, "result-counts": [1]},
            "string count": {**g, "result-counts": {"failed": "0"}},
        }
        for name, entry in cases.items():
            with self.subTest(name):
                self.assertTrue(self.judge(entry), name)

    def test_node_count_and_duplicates(self) -> None:
        self.assertTrue(any("--expect-nodes 2" in x for x in self.judge(self.good(), expect=2)))
        self.assertTrue(any("more than once" in x for x in self.judge(self.good(), self.good(), expect=2)))
        self.assertTrue(self.judge(self.good(), inv=()))
        self.assertTrue(any("DaemonSet" in x for x in self.judge()))

    def test_e2e_flow_rejects_bad_daemonset_entry(self) -> None:
        with tempfile.TemporaryDirectory() as td, mock.patch.object(sq, "log", lambda _m: None):
            fc = FakeCluster(pathlib.Path(td))
            fc.scenario["status"]["plugins"][1] = {"plugin": "systemd-logs", "node": "", "status": "complete",
                                                   "result-status": "timeout", "result-counts": {"failed": 1}}
            fc.save()
            rep = fc.run()
        self.assertEqual(rep["verdict"], "FAIL")
        self.assertFalse(rep["counts_for_gate"])


class CrossCheckTests(unittest.TestCase):
    """P1-3: counts AND (name, status) multiset of CLI detailed vs JUnit."""

    def ev(self) -> dict[str, Any]:
        return SonobuoyOutputTests.crosscheck_ev(self)  # type: ignore[arg-type]

    def detailed(self, items: list[tuple[str, str]]) -> dict[str, Any]:
        return sq.parse_results_detailed(detailed_text(items))

    def test_baseline_passes(self) -> None:
        self.assertEqual(sq.judge_crosscheck(self.ev()), [])

    def test_cli_report_count_changes_are_rejected(self) -> None:
        for key, val in (("skipped", 0), ("total", 3), ("total", 5), ("passed", 4), ("skipped", None)):
            with self.subTest(key=key, val=val):
                ev = self.ev()
                if val is None:
                    del ev["results_report"]["e2e"][key]
                else:
                    ev["results_report"]["e2e"][key] = val
                self.assertTrue(any("`sonobuoy results` counts" in f for f in sq.judge_crosscheck(ev)))

    def test_renamed_passing_testcases_are_rejected(self) -> None:
        items = [(c[0], c[1]) for c in PASSING_CASES]
        items[0] = ("[sig-x] renamed one", "passed")
        items[3] = ("[sig-x] renamed two", "passed")
        ev = self.ev()
        ev["results_detailed"] = self.detailed(items)
        f = sq.judge_crosscheck(ev)
        self.assertTrue(any("multiset differs" in x and "renamed one" in x for x in f), f)
        self.assertFalse(any("detailed` counts" in x for x in f), "counts alone are equal: only the multiset catches it")

    def test_swapped_statuses_and_multiplicity_are_rejected(self) -> None:
        names = [c[0] for c in PASSING_CASES]
        swapped = [(names[0], "skipped"), (names[1], "passed"), (names[2], "passed"), (names[3], "passed")]
        dup = [(names[0], "passed"), (names[1], "passed"), (names[1], "passed"), (names[2], "skipped")]
        for items in (swapped, dup):
            with self.subTest(items=items):
                ev = self.ev()
                ev["results_detailed"] = self.detailed(items)
                self.assertTrue(any("multiset differs" in x for x in sq.judge_crosscheck(ev)))

    def test_pure_multiplicity_difference_is_rejected(self) -> None:
        # Same counts and same SET of (name, status); only multiplicities differ.
        a, b = "[sig-x] A [Conformance]", "[sig-x] B"
        junit_cases = [(a, "passed", 1, ""), (a, "passed", 1, ""), (b, "passed", 1, ""), (QUICK_TEST, "passed", 1, "")]
        ev = self.ev()
        ev["junit"] = junit_summary(junit_cases)
        ev["results_report"]["e2e"].update(total=4, passed=4, skipped=0)
        ev["results_detailed"] = self.detailed([(a, "passed"), (a, "passed"), (b, "passed"), (QUICK_TEST, "passed")])
        self.assertEqual(sq.judge_crosscheck(ev), [])
        ev["results_detailed"] = self.detailed([(a, "passed"), (b, "passed"), (b, "passed"), (QUICK_TEST, "passed")])
        f = sq.judge_crosscheck(ev)
        self.assertEqual(len(f), 1, f)
        self.assertIn("multiset differs", f[0])

    def test_detailed_count_mismatch_and_missing_cases(self) -> None:
        ev = self.ev()
        ev["results_detailed"] = self.detailed([(c[0], c[1]) for c in PASSING_CASES[:3]])
        self.assertTrue(any("detailed` counts" in x for x in sq.judge_crosscheck(ev)))
        ev = self.ev()
        del ev["junit"]["cases"]
        self.assertTrue(any("cannot cross-check" in x for x in sq.judge_crosscheck(ev)))

    def test_status_normalization_matches_junit(self) -> None:
        self.assertEqual([sq.normalize_detailed_status(s) for s in ("PASSED", "pending", "Skipped", "", None, "timeout")],
                         ["passed", "skipped", "skipped", "failed", "failed", "failed"])

    def test_e2e_flow_rejects_altered_cli_outputs(self) -> None:
        detailed = detailed_text([("[SynchronizedBeforeSuite]", "passed"), ("[sig-x] other", "passed"),
                                  ("[sig-apps] Deployment should do things [Conformance]", "skipped"), ("[SynchronizedAfterSuite]", "passed")])
        for override in ({"report": report_text(3, 0, 0)}, {"detailed": detailed}):
            with self.subTest(override=list(override)), tempfile.TemporaryDirectory() as td, mock.patch.object(sq, "log", lambda _m: None):
                rep = FakeCluster(pathlib.Path(td), **override).run()
                self.assertEqual(rep["verdict"], "FAIL")
                self.assertFalse(rep["counts_for_gate"])

    def test_report_drops_case_lists(self) -> None:
        with tempfile.TemporaryDirectory() as td, mock.patch.object(sq, "log", lambda _m: None):
            rep = FakeCluster(pathlib.Path(td)).run()
        self.assertEqual(rep["verdict"], "PASS", rep["failures"])
        for key in ("junit", "results_detailed"):
            self.assertNotIn("cases", rep[key])
            self.assertEqual(rep[key]["case_count"], 4)


def teardown_pinned(work: pathlib.Path, *args: Any, **kw: Any) -> dict[str, Any]:
    """`teardown_work_dir` with the identity pinned now (these fixtures never swap the per-run dir)."""
    with sq.pin_work_dir(work) as pin:
        return sq.teardown_work_dir(work, *args, pin=pin, **kw)


class MountTeardownTests(TmpCase):
    """P1-4: never rmtree(work) through a surviving mount."""

    def setUp(self) -> None:
        super().setUp()
        self.work = self.tmp / "rk sonobuoy-run-x"
        (self.work / "data" / "rootfs").mkdir(parents=True)
        (self.work / "data" / "file").write_text("x")
        self.mounts = self.tmp / "mounts"
        self.esc = str(self.work).replace(" ", "\\040")
        self.mounts.write_text(
            "proc /proc proc rw 0 0\n"
            f"tmpfs {self.esc}/data tmpfs rw 0 0\n"
            f"overlay {self.esc}/data/rootfs overlay rw 0 0\n"
            f"tmpfs {self.esc}-sibling tmpfs rw 0 0\n"
        )
        self.umounted: list[str] = []

    def clean_umount(self, mp: str) -> dict[str, Any]:
        self.umounted.append(mp)
        esc = mp.replace(" ", "\\040")
        self.mounts.write_text("".join(ln + "\n" for ln in self.mounts.read_text().splitlines() if ln.split(" ")[1] != esc))
        return {"ok": True, "error": ""}

    def test_discovers_nested_mounts_deepest_first_and_decodes_escapes(self) -> None:
        got = sq.mounts_beneath(self.work, self.mounts)
        self.assertEqual(got, [f"{self.work}/data/rootfs", f"{self.work}/data"])

    def test_clean_unmount_then_remove(self) -> None:
        td = teardown_pinned(self.work, self.mounts, self.clean_umount)
        self.assertTrue(td["removed"], td)
        self.assertNotIn("error", td)
        self.assertEqual(self.umounted, [f"{self.work}/data/rootfs", f"{self.work}/data"])
        self.assertFalse(self.work.exists())
        self.assertEqual(sq.judge_work_teardown(td), [])

    def assert_preserved(self, td: dict[str, Any]) -> None:
        self.assertFalse(td["removed"])
        self.assertIn("refusing to remove", td["error"])
        self.assertTrue((self.work / "data" / "file").exists(), "work must be preserved")
        self.assertTrue(sq.judge_work_teardown(td))

    def test_unreadable_mount_table_preserves_work(self) -> None:
        self.assert_preserved(teardown_pinned(self.work, self.tmp / "no-such-mounts", self.clean_umount))
        self.assertEqual(self.umounted, [])

    def test_failed_umount_preserves_work(self) -> None:
        td = teardown_pinned(self.work, self.mounts, lambda mp: {"ok": False, "error": "EBUSY"})
        self.assert_preserved(td)
        self.assertEqual(len(td["unmount"]["umount_failures"]), 2)

    def test_failed_umount_is_fatal_even_if_mount_then_vanishes(self) -> None:
        def fail_but_vanish(mp: str) -> dict[str, Any]:
            self.clean_umount(mp)
            return {"ok": False, "error": "rc=32: umount: target is busy"}
        td = teardown_pinned(self.work, self.mounts, fail_but_vanish)
        self.assertEqual(td["unmount"]["remaining"], [])
        self.assert_preserved(td)

    def test_mount_surviving_a_successful_umount_preserves_work(self) -> None:
        td = teardown_pinned(self.work, self.mounts, lambda mp: {"ok": True, "error": ""})
        self.assert_preserved(td)
        self.assertEqual(len(td["unmount"]["remaining"]), 2)

    def test_mount_table_unreadable_after_unmount_preserves_work(self) -> None:
        def umount_then_vanish(mp: str) -> dict[str, Any]:
            res = self.clean_umount(mp)
            if len(self.umounted) == 2:
                self.mounts.unlink()
            return res
        td = teardown_pinned(self.work, self.mounts, umount_then_vanish)
        self.assert_preserved(td)
        self.assertIn("re-read", td["unmount"]["error"])

    def test_default_umount_reports_failure(self) -> None:
        with mock.patch.object(sq.subprocess, "run", side_effect=OSError("no umount")):
            self.assertFalse(sq.default_umount("/x")["ok"])
        with mock.patch.object(sq.subprocess, "run", return_value=subprocess.CompletedProcess([], 32, "", "busy")):
            self.assertFalse(sq.default_umount("/x")["ok"])

    def test_run_local_fails_and_preserves_work_when_mounts_unreadable(self) -> None:
        fc = FakeCluster(self.tmp)
        out, base = self.tmp / "report.json", self.tmp / "wb"

        def fake_resolve(cache: pathlib.Path, stage: pathlib.Path, kubeconfig: pathlib.Path) -> Any:
            return fc.tools, {}

        with mock.patch.object(sq, "resolve_tools", fake_resolve), mock.patch.object(sq, "PROC_MOUNTS", self.tmp / "nope"), \
                mock.patch.dict(os.environ, {"FAKE_SCENARIO": str(fc.scenario_path)}), contextlib.redirect_stdout(io.StringIO()):
            rc = sq.main(["--kubeconfig", str(fc.kubeconfig), "--work-dir", str(base), "--teardown-timeout", "2", "--report-out", str(out)])
        rep = json.loads(out.read_text())
        self.assertEqual((rc, rep["verdict"], rep["counts_for_gate"]), (1, "FAIL", False))
        self.assertTrue(any("work dir teardown FAILED" in f for f in rep["failures"]), rep["failures"])
        self.assertEqual(len(list(base.iterdir())), 1, "work dir must be preserved")


class FakeNodeCluster:
    """Stand-in for NodeLocalCluster: no root, no server; `stop()` returns
    the scripted host teardown record."""

    teardown_result: dict[str, Any] = {}
    kubeconfig_path: pathlib.Path

    def __init__(self, args: Any, run_dir: pathlib.Path) -> None:
        self.kubeconfig = self.kubeconfig_path
        self.teardown: dict[str, Any] = {"server_exit": "killed"}

    def start(self) -> dict[str, Any]:
        return {"node_name": sq.NODE_NAME}

    def stop(self) -> dict[str, Any]:
        if isinstance(self.teardown_result, Exception):
            raise self.teardown_result
        return dict(self.teardown_result)


CLEAN_RUNTIME_TEARDOWN = {"unmount": {"ok": True, "mounts": [], "umount_failures": [], "remaining": []}, "removed": True}
CLEAN_NODE_TEARDOWN = {"server_exit": "sigterm", "server_rc": 0, "nft_table_removed_by_server": True, "ip_forward_restored": "0",
                       "runtime_dir_teardown": CLEAN_RUNTIME_TEARDOWN}


class HostCleanupVerdictTests(TmpCase):
    """P1-5: failed host cleanup fails the final verdict."""

    def test_judge_node_teardown(self) -> None:
        self.assertEqual(sq.judge_node_teardown(CLEAN_NODE_TEARDOWN), [])
        bad = {
            "sigkill": {"server_exit": "killed", "server_rc": -9},
            "unkillable": {"server_exit": "unkillable", "server_rc": None},
            "exited early": {"server_exit": "exited-early", "server_rc": 0},
            "rc != 0": {"server_rc": 1},
            "rc missing": {"server_rc": None},
            "ip_forward": {"ip_forward_error": "EPERM"},
            "nft left": {"nft_table_removed_by_server": False},
            "nft unknown": {"nft_table_removed_by_server": None, "nft_inspection_error": "no nft"},
            "nft error": {"nft_error": "boom"},
            "cgroup": {"cgroup_error": "EBUSY"},
            "stop raised": {"stop_error": "RuntimeError: x"},
            "runtime dir unrecorded": {"runtime_dir_teardown": None},
            "runtime dir mount leaked": {"runtime_dir_teardown": {"unmount": {"ok": False, "remaining": ["/run/rksq-x/netns"]},
                                                                  "removed": False, "error": "refusing to remove"}},
            "runtime dir not removed": {"runtime_dir_teardown": {"unmount": {"ok": True}, "removed": False, "error": "removal incomplete"}},
        }
        for name, patch in bad.items():
            with self.subTest(name):
                self.assertTrue(sq.judge_node_teardown({**CLEAN_NODE_TEARDOWN, **patch}), name)

    def test_finalize_host_report_forces_fail(self) -> None:
        passing = {"verdict": "PASS", "counts_for_gate": True, "failures": []}
        self.assertEqual(sq.finalize_host_report(dict(passing, failures=[]), CLEAN_NODE_TEARDOWN, {"removed": True, "unmount": {"ok": True}})["verdict"], "PASS")
        for nt, wt in (({**CLEAN_NODE_TEARDOWN, "server_exit": "killed"}, None), (CLEAN_NODE_TEARDOWN, {"removed": False, "error": "x"})):
            rep = sq.finalize_host_report(dict(passing, failures=[]), nt, wt)
            self.assertEqual((rep["verdict"], rep["counts_for_gate"]), ("FAIL", False))

    def run_node_local(self, teardown: Any) -> tuple[int, dict[str, Any], pathlib.Path]:
        fc = FakeCluster(self.tmp)
        out, base = self.tmp / "report.json", self.tmp / "wb"
        fake_cls = type("FNC", (FakeNodeCluster,), {"teardown_result": teardown, "kubeconfig_path": fc.kubeconfig})
        fake_cd = type("CD", (), {"DEFAULT_COREDNS_IMAGE": "registry.k8s.io/coredns/coredns:v1.12.0@sha256:" + "e" * 64})
        with mock.patch.object(sq, "resolve_tools", lambda c, s, k: (fc.tools, {})), mock.patch.object(sq, "NodeLocalCluster", fake_cls), \
                mock.patch.object(sq, "load_coredns_gate", lambda: fake_cd), mock.patch.object(sq, "_require_node_local_root", lambda: None), \
                mock.patch.dict(os.environ, {"FAKE_SCENARIO": str(fc.scenario_path)}), contextlib.redirect_stdout(io.StringIO()):
            rc = sq.main(["--node-local", "--bin-dir", str(self.tmp), "--work-dir", str(base), "--teardown-timeout", "2", "--report-out", str(out)])
        return rc, json.loads(out.read_text()), base

    def test_run_local_clean_host_teardown_passes(self) -> None:
        rc, rep, base = self.run_node_local(CLEAN_NODE_TEARDOWN)
        # --node-local boots a SINGLE node: a clean PASS, but never gate evidence (Astra R6 P1-2).
        self.assertEqual((rc, rep["verdict"], rep["counts_for_gate"]), (0, "PASS", False), rep.get("failures"))
        self.assertTrue(any("single-node smoke run" in x for x in rep["gate_exclusions"]), rep["gate_exclusions"])
        self.assertEqual(list(base.iterdir()), [])

    def test_run_local_dirty_host_teardown_fails(self) -> None:
        for name, patch in (("sigkill", {"server_exit": "killed", "server_rc": -9}), ("rc", {"server_rc": 2}),
                            ("ip_forward", {"ip_forward_error": "EPERM"}), ("nft", {"nft_table_removed_by_server": False})):
            with self.subTest(name):
                for p in self.tmp.iterdir():
                    if p.is_dir():
                        shutil.rmtree(p)
                    else:
                        p.unlink()
                rc, rep, _ = self.run_node_local({**CLEAN_NODE_TEARDOWN, **patch})
                self.assertEqual((rc, rep["verdict"], rep["counts_for_gate"]), (1, "FAIL", False), name)

    def test_stop_exception_is_recorded_and_work_still_removed(self) -> None:
        rc, rep, base = self.run_node_local(RuntimeError("stop blew up"))
        self.assertEqual((rc, rep["verdict"]), (1, "FAIL"))
        self.assertIn("stop blew up", rep["node_teardown"]["stop_error"])
        self.assertEqual(list(base.iterdir()), [])


class SshExpectNodesTests(TmpCase):
    """P1-6: --expect-nodes reaches the remote --node-local run; impossible values are refused."""

    def remote_args(self, *extra: str) -> list[str]:
        script = sq.remote_script(sq.parse_args(["--ssh-host", "node", "--bin-dir", "bin", *extra]))
        cmd = script.split("test_sonobuoy_quick.py\" ", 1)[1]
        return shlex.split(cmd.replace('"$d"', "/stage"))

    def test_expect_nodes_is_forwarded(self) -> None:
        argv = self.remote_args("--expect-nodes", "1")
        self.assertEqual(argv[argv.index("--expect-nodes") + 1], "1")
        self.assertEqual(sq.parse_args(argv).expect_nodes, 1)
        self.assertNotIn("--expect-nodes", self.remote_args())

    def test_multi_node_expectation_is_a_usage_error_before_staging(self) -> None:
        with mock.patch.object(sq, "run_remote", side_effect=AssertionError("must not stage")), mock.patch.object(sq, "run_local", side_effect=AssertionError("must not run")), \
                contextlib.redirect_stderr(io.StringIO()) as err:
            self.assertEqual(sq.main(["--ssh-host", "node", "--bin-dir", "bin", "--expect-nodes", "2"]), 2)
            self.assertEqual(sq.main(["--node-local", "--bin-dir", "bin", "--expect-nodes", "2"]), 2)
        self.assertIn("SINGLE-node", err.getvalue())
        with self.assertRaises(sq.GateError):
            sq.validate_args(sq.parse_args(["--ssh-host", "node", "--bin-dir", "bin", "--expect-nodes", "3"]))
        sq.validate_args(sq.parse_args(["--ssh-host", "node", "--bin-dir", "bin", "--expect-nodes", "1"]))


class ServerArgTests(TmpCase):
    """--server-arg: appended after the server defaults (last flag wins), forwarded
    over --ssh-host, validated, recorded, and never counted for the gate."""

    RUN = {"data_dir": "/d", "api_port": 1, "metrics_port": 2, "node_ip": "192.0.2.1", "cluster_dns": "10.96.0.10",
           "cluster_domain": "cluster.local", "rt_dir": pathlib.Path("/r"), "cg_parent": "/c", "cni_conf_dir": "/n", "cni_bin_dir": "/b"}

    def test_extra_flags_follow_the_defaults_so_they_override(self) -> None:
        base = sq.server_argv(pathlib.Path("/bin-dir"), self.RUN)
        self.assertEqual(base[-2:], ["--wal-fdatasync", "--allow-volatile-wal"])
        argv = sq.server_argv(pathlib.Path("/bin-dir"), self.RUN, ["--wal-fdatasync=false"])
        self.assertEqual(argv, [*base, "--wal-fdatasync=false"])
        self.assertGreater(argv.index("--wal-fdatasync=false"), argv.index("--wal-fdatasync"))

    def test_parse_and_validate(self) -> None:
        args = sq.parse_args(["--node-local", "--bin-dir", "bin", "--server-arg=--wal-fdatasync=false", "--server-arg=--audit-log=/x"])
        self.assertEqual(args.server_arg, ["--wal-fdatasync=false", "--audit-log=/x"])
        sq.validate_args(args)
        self.assertEqual(sq.parse_args(["--node-local", "--bin-dir", "bin"]).server_arg, [])
        for bad in (["--kubeconfig", __file__, "--server-arg=--x"],
                    ["--node-local", "--bin-dir", "bin", "--server-arg=positional"],
                    ["--node-local", "--bin-dir", "bin", "--server-arg=--"],
                    ["--node-local", "--bin-dir", "bin", "--server-arg=--a\n--b"]):
            with self.subTest(bad=bad), self.assertRaises(sq.GateError):
                sq.validate_args(sq.parse_args(bad))

    def test_forwarded_to_the_remote_node_local_run(self) -> None:
        script = sq.remote_script(sq.parse_args(["--ssh-host", "node", "--bin-dir", "bin", "--server-arg=--wal-fdatasync=false"]))
        cmd = script.split("test_sonobuoy_quick.py\" ", 1)[1]
        argv = shlex.split(cmd.replace('"$d"', "/stage"))
        self.assertIn("--server-arg=--wal-fdatasync=false", argv)
        remote = sq.parse_args(argv)
        self.assertEqual(remote.server_arg, ["--wal-fdatasync=false"])
        sq.validate_args(remote)
        self.assertNotIn("--server-arg", sq.remote_node_argv(sq.parse_args(["--ssh-host", "node", "--bin-dir", "bin"])))

    def test_server_args_never_count_for_the_gate(self) -> None:
        rep = sq.exclude_server_args({"verdict": "PASS", "counts_for_gate": True, "failures": []}, ["--wal-fdatasync=false"])
        self.assertEqual((rep["verdict"], rep["counts_for_gate"]), ("PASS", False))
        self.assertEqual(rep["server_extra_args"], ["--wal-fdatasync=false"])
        self.assertEqual(rep["gate_exclusions"].count(sq.SERVER_ARG_EXCLUSION), 1)
        again = sq.exclude_server_args(rep, ["--wal-fdatasync=false"])
        self.assertEqual(again["gate_exclusions"].count(sq.SERVER_ARG_EXCLUSION), 1)
        clean = sq.exclude_server_args({"verdict": "PASS", "counts_for_gate": True, "failures": []}, [])
        self.assertTrue(clean["counts_for_gate"])
        self.assertNotIn("server_extra_args", clean)


# ---------------------------------------------------------------------------
# Astra R2: scoped delete, result-counts, symlinked work dir, keep-workdir, PSA
# ---------------------------------------------------------------------------


def fake_resolver(fc: FakeCluster, seen: list[pathlib.Path] | None = None) -> Any:
    def resolve(cache: pathlib.Path, stage: pathlib.Path, kubeconfig: pathlib.Path) -> Any:
        if seen is not None:
            seen.append(stage.parent)
        return fc.tools, {}
    return resolve


def run_kubeconfig_main(fc: FakeCluster, base: pathlib.Path, *extra: str, resolver: Any = None,
                        mounts: pathlib.Path | None = None) -> tuple[int, dict[str, Any]]:
    out = fc.tmp / "report.json"
    with contextlib.ExitStack() as stack:
        stack.enter_context(mock.patch.object(sq, "resolve_tools", resolver or fake_resolver(fc)))
        if mounts is not None:
            stack.enter_context(mock.patch.object(sq, "PROC_MOUNTS", mounts))
        stack.enter_context(mock.patch.dict(os.environ, {"FAKE_SCENARIO": str(fc.scenario_path)}))
        stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
        rc = sq.main(["--kubeconfig", str(fc.kubeconfig), "--work-dir", str(base), "--teardown-timeout", "1",
                      "--report-out", str(out), *extra])
    return rc, json.loads(out.read_text())


class ScopedDeleteTests(TmpCase):
    """R2 P1-1: `sonobuoy delete --all` only on the cluster this harness booted."""

    def state(self, fc: FakeCluster) -> dict[str, Any]:
        return json.loads(fc.state_path.read_text())

    def delete_calls(self, fc: FakeCluster) -> list[list[str]]:
        return [a for a in fc.calls("sonobuoy") if a[0] == "delete"]

    def test_delete_args_never_all_unless_exclusive(self) -> None:
        fc = FakeCluster(self.tmp)
        for kw in ({}, {"allow_control": True}, {"exclusive_cluster": False}, {"exclusive_cluster": 1},
                   {"exclusive_cluster": "yes"}, {"expect_nodes": 2}):
            with self.subTest(kw=kw):
                # R3 P1-2: a shared cluster never gets ANY `sonobuoy delete` (name-only, no UID precondition).
                with self.assertRaises(sq.GateError):
                    sq.sonobuoy_delete_args(fc.tools, sq.GateOptions(**kw))
        argv, scope = sq.sonobuoy_delete_args(fc.tools, sq.GateOptions(exclusive_cluster=True))
        self.assertIn("--all", argv)
        self.assertEqual(scope, sq.DELETE_SCOPE_ALL)

    def test_external_cluster_owned_cleanup_succeeds_without_all(self) -> None:
        fc = make_two_node(FakeCluster(self.tmp))
        rep = fc.run()
        self.assertEqual(rep["verdict"], "PASS", rep["failures"])
        self.assertTrue(rep["counts_for_gate"])
        self.assertEqual(self.delete_calls(fc), [], "no name-only `sonobuoy delete` on a shared cluster")
        raw = [a for a in fc.calls("kubectl") if a[2:4] == ["delete", "--raw"]]
        rbac_name = sq.run_rbac_name(rep["namespace_owner"]["run_id"])
        # The ClusterRoleBinding (the live grant) is revoked before its ClusterRole.
        # Astra R7 P1-2: the RBAC grant is revoked BEFORE the namespace DELETE.
        self.assertEqual([a[4] for a in raw], [f"/apis/rbac.authorization.k8s.io/v1/clusterrolebindings/{rbac_name}",
                                               f"/apis/rbac.authorization.k8s.io/v1/clusterroles/{rbac_name}",
                                               "/api/v1/namespaces/sonobuoy"])
        self.assertEqual(rep["teardown"]["delete_scope"], sq.DELETE_SCOPE_RUN)
        self.assertTrue(rep["teardown"]["delete_ok"] and rep["teardown"]["verified"])
        after = self.state(fc)
        self.assertEqual((after["ns"], after["rbac"], after["e2e_ns"]), (False, [], []))

    def test_external_cluster_spares_another_run_started_after_preflight(self) -> None:
        for kw in ({}, {"allow_control": True}):
            with self.subTest(kw=kw):
                version = K3S_VERSION if kw else RUSTKUBE_VERSION
                fc = FakeCluster(pathlib.Path(tempfile.mkdtemp(dir=self.tmp)), foreign_after_preflight=True, version=version)
                rep = fc.run(teardown_timeout_s=0.2, **kw)
                self.assertTrue(rep["teardown"]["ownership_verified"])
                self.assertTrue(all("--all" not in c for c in self.delete_calls(fc)))
                after = self.state(fc)
                self.assertFalse(after["ns"], "our verified namespace is deleted")
                self.assertEqual(after["e2e_ns"], ["namespace/foreign-e2e-7"], "another run's e2e namespace must survive")
                self.assertEqual(after["rbac"], ["clusterrole.rbac.authorization.k8s.io/sonobuoy-serviceaccount-other-run"],
                                 "only RBAC labelled namespace=sonobuoy is ours")
                # Unattributable leftovers are reported (FAIL), never deleted.
                self.assertEqual(rep["verdict"], "FAIL")
                self.assertFalse(rep["counts_for_gate"])
                self.assertIn("e2e_namespaces: namespace/foreign-e2e-7", rep["teardown"]["leftovers"])

    def test_external_leaked_e2e_namespace_fails_and_is_not_swept(self) -> None:
        fc = FakeCluster(self.tmp, leak_e2e_ns=True)
        rep = fc.run(teardown_timeout_s=0.2)
        self.assertEqual((rep["verdict"], rep["counts_for_gate"]), ("FAIL", False))
        self.assertEqual(self.state(fc)["e2e_ns"], ["namespace/pods-4242"])
        self.assertTrue(all("--all" not in c for c in self.delete_calls(fc)))

    def test_exclusive_cluster_uses_all(self) -> None:
        fc = FakeCluster(self.tmp, leak_e2e_ns=True)
        rep = fc.run(exclusive_cluster=True)
        self.assertEqual(rep["verdict"], "PASS", rep["failures"])
        self.assertIn("--all", self.delete_calls(fc)[0])
        self.assertEqual(rep["teardown"]["delete_scope"], sq.DELETE_SCOPE_ALL)
        self.assertEqual(self.state(fc)["e2e_ns"], [])

    def test_kubeconfig_cli_never_passes_all(self) -> None:
        fc = FakeCluster(self.tmp)
        rc, rep = run_kubeconfig_main(fc, self.tmp / "wb")
        self.assertEqual((rc, rep["verdict"]), (0, "PASS"), rep["failures"])
        self.assertNotIn("--all", rep["teardown"]["delete"]["args"])
        self.assertTrue(all("--all" not in c for c in self.delete_calls(fc)))
        self.assertEqual(rep["teardown"]["delete_scope"], sq.DELETE_SCOPE_RUN)

    def test_node_local_cli_uses_all(self) -> None:
        rc, rep, _ = HostCleanupVerdictTests.run_node_local(self, CLEAN_NODE_TEARDOWN)  # type: ignore[arg-type]
        self.assertEqual((rc, rep["verdict"]), (0, "PASS"), rep["failures"])
        self.assertIn("--all", rep["teardown"]["delete"]["args"])
        self.assertEqual(rep["teardown"]["delete_scope"], sq.DELETE_SCOPE_ALL)


class ResultCountsTests(unittest.TestCase):
    """R2 P1-2: a complete/passed entry without a `result-counts` object fails."""

    def judge(self, e2e_counts: Any = {"passed": 3}, ds_counts: Any = {"passed": 1}, extra: list[dict[str, Any]] | None = None,
              drop: str = "") -> list[str]:
        e2e = {"plugin": "e2e", "node": "global", "status": "complete", "result-status": "passed", "result-counts": e2e_counts}
        ds = {"plugin": "systemd-logs", "node": "node-a", "status": "complete", "result-status": "passed", "result-counts": ds_counts}
        for entry in (e2e, ds):
            if entry["plugin"] == drop:
                del entry["result-counts"]
        doc = {"status": "complete", "plugins": [e2e, ds, *(extra or [])]}
        return sq.judge_status(sq.summarize_status(doc), ["node-a"])

    def test_baseline_and_sparse_objects_pass(self) -> None:
        self.assertEqual(self.judge(), [])
        self.assertEqual(self.judge({"passed": 3}, {"passed": 1}), [])
        self.assertEqual(self.judge({"passed": 3, "skipped": 7, "failed": 0}, {"passed": 1, "errors": 0}), [])

    def test_missing_result_counts_on_systemd_logs_fails(self) -> None:
        f = self.judge(drop="systemd-logs")
        self.assertEqual(f, ["systemd-logs node 'node-a': result-counts missing"])

    def test_missing_result_counts_on_e2e_fails(self) -> None:
        self.assertEqual(self.judge(drop="e2e"), ["e2e plugin result-counts missing"])

    def test_null_or_non_object_or_zero_passed_fails(self) -> None:
        for name, counts in (("null", None), ("list", [1]), ("string", "passed"), ("empty", {}), ("zero", {"passed": 0}),
                             ("bool", {"passed": True}), ("negative", {"passed": 1, "skipped": -1}), ("str val", {"passed": "1"})):
            for plugin in ("e2e", "systemd-logs"):
                with self.subTest(name=name, plugin=plugin):
                    f = self.judge(**({"e2e_counts": counts} if plugin == "e2e" else {"ds_counts": counts}))
                    self.assertTrue(any("result-counts" in x for x in f), f)

    def test_other_plugins_need_a_counts_object_too(self) -> None:
        other = {"plugin": "extra", "node": "global", "status": "complete", "result-status": "passed"}
        self.assertTrue(any("plugin extra" in x and "result-counts missing" in x for x in self.judge(extra=[other])))
        self.assertEqual(self.judge(extra=[{**other, "result-counts": {}}]), [])
        self.assertTrue(self.judge(extra=[{**other, "result-counts": {"failed": 1}}]))

    def test_e2e_flow_with_missing_systemd_logs_counts_fails(self) -> None:
        with tempfile.TemporaryDirectory() as td, mock.patch.object(sq, "log", lambda _m: None):
            fc = FakeCluster(pathlib.Path(td))
            del fc.scenario["status"]["plugins"][1]["result-counts"]
            fc.save()
            rep = fc.run()
        self.assertEqual((rep["verdict"], rep["counts_for_gate"]), ("FAIL", False))
        self.assertIn("systemd-logs node 'node-a': result-counts missing", rep["failures"])


class SymlinkedWorkDirTests(TmpCase):
    """R2 P1-4: a symlinked work dir cannot hide a surviving mount from rmtree."""

    def setUp(self) -> None:
        super().setUp()
        self.real = self.tmp / "real"
        self.real_work = self.real / "rk-run"
        (self.real_work / "data").mkdir(parents=True)
        (self.real_work / "data" / "file").write_text("x")
        (self.tmp / "link").symlink_to(self.real, target_is_directory=True)
        self.work = self.tmp / "link" / "rk-run"  # what a symlinked --work-dir yields
        self.mp = f"{self.real_work}/data"
        self.mounts = self.tmp / "mounts"
        self.mounts.write_text(f"proc /proc proc rw 0 0\ntmpfs {self.mp} tmpfs rw 0 0\n")
        self.umounted: list[str] = []

    def noop_umount(self, mp: str) -> dict[str, Any]:
        self.umounted.append(mp)
        return {"ok": True, "error": ""}

    def clean_umount(self, mp: str) -> dict[str, Any]:
        self.umounted.append(mp)
        self.mounts.write_text("".join(ln + "\n" for ln in self.mounts.read_text().splitlines() if ln.split(" ")[1] != mp))
        return {"ok": True, "error": ""}

    def test_literal_comparison_alone_would_miss_the_mount(self) -> None:
        self.assertNotEqual(str(self.work), str(self.real_work))
        self.assertFalse(self.mp.startswith(str(self.work) + "/"))
        self.assertEqual(sq.mounts_beneath(self.work, self.mounts), [self.mp])
        self.assertEqual(sq.canonical_path(self.work), str(self.real_work))

    def test_surviving_mount_blocks_rmtree(self) -> None:
        td = teardown_pinned(self.work, self.mounts, self.noop_umount)
        self.assertEqual(self.umounted, [self.mp])
        self.assertEqual(td["unmount"]["remaining"], [self.mp])
        self.assertFalse(td["removed"])
        self.assertIn("refusing to remove", td["error"])
        self.assertTrue((self.real_work / "data" / "file").exists(), "rmtree must not run through a surviving mount")
        self.assertTrue(sq.judge_work_teardown(td))

    def test_clean_unmount_removes_through_canonical_path(self) -> None:
        td = teardown_pinned(self.work, self.mounts, self.clean_umount)
        self.assertTrue(td["removed"], td)
        self.assertEqual(sq.judge_work_teardown(td), [])
        self.assertFalse(self.real_work.exists())
        self.assertTrue((self.tmp / "link").is_symlink() and self.real.is_dir(), "only the per-run dir is removed")

    def test_unresolvable_path_fails_closed(self) -> None:
        loop = self.tmp / "loop"
        loop.symlink_to(loop)
        with sq.pin_work_dir(self.work) as pin:
            for bad in (loop / "rk-run", self.tmp / "missing" / "rk-run"):
                with self.subTest(bad=bad):
                    with self.assertRaises(OSError):
                        sq.mounts_beneath(bad, self.mounts)
                    self.umounted.clear()
                    td = sq.teardown_work_dir(bad, self.mounts, self.clean_umount, pin=pin)
                    self.assertEqual(self.umounted, [])
                    self.assertFalse(td["removed"])
                    self.assertIn("refusing to unmount or remove", td["error"])
                    self.assertIn("cannot lstat", td["unmount"]["error"])
                    self.assertTrue(sq.judge_work_teardown(td))
                    td = sq.unmount_beneath(bad, self.mounts, self.clean_umount)  # the scan itself also fails closed
                    self.assertFalse(td["ok"])
                    self.assertIn("cannot scan", td["error"])
                    self.assertEqual(self.umounted, [])

    def test_run_local_resolves_symlinked_work_dir_and_detects_mount(self) -> None:
        real_base, link_base = self.tmp / "realbase", self.tmp / "linkbase"
        real_base.mkdir(mode=0o700)
        link_base.symlink_to(real_base, target_is_directory=True)
        fc = FakeCluster(self.tmp)
        mounts = self.tmp / "run-mounts"
        seen: list[pathlib.Path] = []

        def resolver(cache: pathlib.Path, stage: pathlib.Path, kubeconfig: pathlib.Path) -> Any:
            work = stage.parent
            seen.append(work)
            (work / "data").mkdir(mode=0o700, exist_ok=True)
            # The kernel lists the canonical path of a mount made under the work dir.
            mounts.write_text(f"tmpfs {os.path.realpath(work)}/data tmpfs rw 0 0\n")
            return fc.tools, {}

        with mock.patch.object(sq, "default_umount", lambda mp: {"ok": True, "error": ""}):
            rc, rep = run_kubeconfig_main(fc, link_base, resolver=resolver, mounts=mounts)
        self.assertEqual(len(seen), 1)
        self.assertEqual(str(seen[0]), os.path.realpath(seen[0]), "per-run work dir path must be symlink-free")
        self.assertEqual(seen[0].parent, real_base)
        self.assertEqual((rc, rep["verdict"], rep["counts_for_gate"]), (1, "FAIL", False))
        self.assertEqual(rep["work_teardown"]["unmount"]["remaining"], [f"{seen[0]}/data"])
        self.assertTrue(any("work dir teardown FAILED" in f for f in rep["failures"]), rep["failures"])
        self.assertTrue(seen[0].is_dir(), "work dir must be preserved")


class KeepWorkdirTests(TmpCase):
    """R2 P1-5: --keep-workdir still tears down mounts and never counts for the gate."""

    def setUp(self) -> None:
        super().setUp()
        self.work = self.tmp / "rk-run"
        (self.work / "data").mkdir(parents=True)
        (self.work / "data" / "file").write_text("x")
        self.mounts = self.tmp / "mounts"
        self.mounts.write_text(f"tmpfs {self.work}/data tmpfs rw 0 0\n")
        self.umounted: list[str] = []

    def clean_umount(self, mp: str) -> dict[str, Any]:
        self.umounted.append(mp)
        self.mounts.write_text("")
        return {"ok": True, "error": ""}

    def test_keep_still_unmounts_and_verifies(self) -> None:
        td = teardown_pinned(self.work, self.mounts, self.clean_umount, keep=True)
        self.assertEqual(self.umounted, [f"{self.work}/data"])
        self.assertTrue(td["kept"] and td["unmount"]["ok"])
        self.assertEqual(td["unmount"]["remaining"], [])
        self.assertFalse(td["removed"])
        self.assertTrue((self.work / "data" / "file").exists(), "files are kept")
        self.assertEqual(sq.judge_work_teardown(td), [])

    def test_keep_with_surviving_or_unverifiable_mounts_fails(self) -> None:
        for name, mounts, umount in (("survives", self.mounts, lambda mp: {"ok": True, "error": ""}),
                                     ("umount fails", self.mounts, lambda mp: {"ok": False, "error": "EBUSY"}),
                                     ("unreadable", self.tmp / "nope", self.clean_umount)):
            with self.subTest(name):
                td = teardown_pinned(self.work, mounts, umount, keep=True)
                self.assertTrue(td["kept"])
                f = sq.judge_work_teardown(td)
                self.assertTrue(f and "--keep-workdir" in f[0], f)
                rep = sq.finalize_host_report({"verdict": "PASS", "counts_for_gate": True, "failures": []}, None, td)
                self.assertEqual((rep["verdict"], rep["counts_for_gate"]), ("FAIL", False))

    def test_legacy_kept_record_without_mount_check_fails(self) -> None:
        self.assertTrue(sq.judge_work_teardown({"kept": True}))

    def test_kept_run_never_counts_for_gate(self) -> None:
        td = teardown_pinned(self.work, self.mounts, self.clean_umount, keep=True)
        rep = sq.finalize_host_report({"verdict": "PASS", "counts_for_gate": True, "failures": []}, CLEAN_NODE_TEARDOWN, td)
        self.assertEqual((rep["verdict"], rep["counts_for_gate"]), ("PASS", False))
        self.assertIn(sq.KEEP_WORKDIR_EXCLUSION, rep["gate_exclusions"])
        for wt in (None, {"removed": False, "unmount": {"ok": True}}):
            self.assertFalse(sq.finalize_host_report({"verdict": "PASS", "counts_for_gate": True, "failures": []}, None, wt)["counts_for_gate"])

    def test_main_keep_workdir_runs_mount_teardown_and_is_excluded(self) -> None:
        fc = FakeCluster(self.tmp)
        empty = self.tmp / "empty-mounts"
        empty.write_text("proc /proc proc rw 0 0\n")
        base = self.tmp / "wb"
        with mock.patch.object(sq, "unmount_beneath", wraps=sq.unmount_beneath) as spy:
            rc, rep = run_kubeconfig_main(fc, base, "--keep-workdir", mounts=empty)
        self.assertEqual(spy.call_count, 1, "mount teardown must run under --keep-workdir")
        self.assertEqual((rc, rep["verdict"], rep["counts_for_gate"]), (0, "PASS", False), rep["failures"])
        self.assertTrue(rep["work_teardown"]["kept"] and rep["work_teardown"]["unmount"]["ok"])
        self.assertEqual(len(list(base.iterdir())), 1, "work dir files are kept")

    def test_main_keep_workdir_with_unreadable_mounts_fails(self) -> None:
        fc = FakeCluster(self.tmp)
        rc, rep = run_kubeconfig_main(fc, self.tmp / "wb", "--keep-workdir", mounts=self.tmp / "nope")
        self.assertEqual((rc, rep["verdict"], rep["counts_for_gate"]), (1, "FAIL", False))
        self.assertTrue(any("--keep-workdir" in f for f in rep["failures"]), rep["failures"])


class NamespacePodSecurityTests(TmpCase):
    """R2 P2: the claimed namespace carries Sonobuoy's Pod Security label."""

    def test_manifest_labels(self) -> None:
        rid = sq.new_run_id()
        meta = sq.namespace_manifest(rid)["metadata"]
        self.assertEqual(meta["name"], "sonobuoy")
        self.assertEqual(meta["labels"], {sq.RUN_ID_KEY: rid, "pod-security.kubernetes.io/enforce": "privileged"})
        self.assertEqual(meta["annotations"], {sq.RUN_ID_KEY: rid})

    def test_claimed_manifest_on_disk_carries_label(self) -> None:
        fc = FakeCluster(self.tmp)
        rep = fc.run()
        self.assertEqual(rep["verdict"], "PASS", rep["failures"])
        meta = json.loads((self.tmp / "work" / "sonobuoy-namespace.json").read_text())["metadata"]
        self.assertEqual(meta["labels"]["pod-security.kubernetes.io/enforce"], "privileged")
        self.assertEqual(meta["labels"][sq.RUN_ID_KEY], rep["namespace_owner"]["run_id"])
        self.assertEqual(meta["annotations"][sq.RUN_ID_KEY], rep["namespace_owner"]["run_id"])


# ---------------------------------------------------------------------------
# Astra R3: pinned work-dir identity, UID-preconditioned deletes, bytes mount
# table, --keep-workdir over ssh, malformed status entries, ssh verdict seal
# ---------------------------------------------------------------------------


class WorkDirIdentityTests(TmpCase):
    """R3 P1-1: teardown never unmounts or deletes a replacement of the per-run dir."""

    def setUp(self) -> None:
        super().setUp()
        self.base = self.tmp / "base"
        self.work = self.base / "rk-sonobuoy-run-x"
        (self.work / "data").mkdir(parents=True)
        (self.work / "data" / "file").write_text("x")
        self.victim = self.tmp / "victim"
        (self.victim / "sub").mkdir(parents=True)
        (self.victim / "precious").write_text("keep me")
        self.mounts = self.tmp / "mounts"
        # A live mount under the symlink target: following the symlink would `umount -l` it.
        self.mounts.write_text(f"proc /proc proc rw 0 0\ntmpfs {self.victim}/sub tmpfs rw 0 0\n")
        self.umounted: list[str] = []

    def spy_umount(self, mp: str) -> dict[str, Any]:
        self.umounted.append(mp)
        return {"ok": True, "error": ""}

    def swap_for_symlink(self) -> None:
        self.work.rename(self.tmp / "moved-aside")
        self.work.symlink_to(self.victim, target_is_directory=True)

    def assert_victim_intact(self) -> None:
        self.assertEqual((self.victim / "precious").read_text(), "keep me")
        self.assertTrue((self.victim / "sub").is_dir())

    def test_astra_symlink_replacement_stops_before_unmount_and_deletion(self) -> None:
        with sq.pin_work_dir(self.work) as pin:
            self.swap_for_symlink()
            with mock.patch.object(sq.shutil, "rmtree") as rmtree, mock.patch.object(sq, "remove_pinned_tree") as rm_pinned:
                td = sq.teardown_work_dir(self.work, self.mounts, self.spy_umount, pin=pin)
            rmtree.assert_not_called()
            rm_pinned.assert_not_called()
            self.assertEqual(self.umounted, [], "must stop BEFORE unmounting through the symlink")
            self.assertFalse(td["removed"])
            self.assertIn("replaced by a symlink", td["error"])
            self.assertTrue(sq.judge_work_teardown(td))
            self.assert_victim_intact()
            # Without mocks too: the real removal path never runs and the target survives.
            td = sq.teardown_work_dir(self.work, self.mounts, self.spy_umount, pin=pin)
            self.assertFalse(td["removed"])
            self.assertEqual(self.umounted, [])
            self.assert_victim_intact()

    def test_replacement_directory_is_not_unmounted_or_deleted(self) -> None:
        with sq.pin_work_dir(self.work) as pin:
            self.work.rename(self.tmp / "moved-aside")
            self.work.mkdir()
            (self.work / "other-run").write_text("not ours")
            td = sq.teardown_work_dir(self.work, self.mounts, self.spy_umount, pin=pin)
            self.assertFalse(td["removed"])
            self.assertIn("!= pinned", td["error"])
            self.assertEqual(self.umounted, [])
            self.assertEqual((self.work / "other-run").read_text(), "not ours")
            td = sq.teardown_work_dir(self.work, self.mounts, self.spy_umount, pin=pin, keep=True)
            self.assertTrue(td["kept"] and sq.judge_work_teardown(td), "--keep-workdir must not unmount a replacement either")
            self.assertEqual(self.umounted, [])

    def test_swap_during_unmount_stops_before_deletion(self) -> None:
        with sq.pin_work_dir(self.work) as pin:
            self.mounts.write_text(f"tmpfs {self.work}/data tmpfs rw 0 0\n")

            def umount_then_swap(mp: str) -> dict[str, Any]:
                self.umounted.append(mp)
                self.mounts.write_text("")
                self.swap_for_symlink()
                return {"ok": True, "error": ""}

            with mock.patch.object(sq, "remove_pinned_tree") as rm_pinned:
                td = sq.teardown_work_dir(self.work, self.mounts, umount_then_swap, pin=pin)
            rm_pinned.assert_not_called()
            self.assertEqual(self.umounted, [f"{self.work}/data"])
            self.assertFalse(td["removed"])
            self.assertIn("refusing to remove", td["error"])
            self.assert_victim_intact()

    def test_missing_or_bad_pin_fails_closed(self) -> None:
        closed_pin = sq.pin_work_dir(self.work)
        closed_pin.close()
        for pin in (None, (1,), (1, 2), ("a", "b"), (True, 1), [1, 2], closed_pin):
            with self.subTest(pin=pin):
                td = sq.teardown_work_dir(self.work, self.mounts, self.spy_umount, pin=pin)  # type: ignore[arg-type]
                self.assertFalse(td["removed"])
                self.assertIn("no pinned", td["error"])
                self.assertEqual(self.umounted, [])
                self.assertTrue((self.work / "data" / "file").exists())

    def test_pin_refuses_symlink_and_non_directory(self) -> None:
        link = self.tmp / "link"
        link.symlink_to(self.work, target_is_directory=True)
        with self.assertRaises(sq.GateError):
            sq.pin_work_dir(link)
        with self.assertRaises(sq.GateError):
            sq.pin_work_dir(self.work / "data" / "file")

    def test_fd_removal_unlinks_inner_symlinks_without_following(self) -> None:
        (self.work / "data" / "escape").symlink_to(self.victim, target_is_directory=True)
        (self.work / "data" / "nested" / "deeper").mkdir(parents=True)
        (self.work / "data" / "nested" / "deeper" / "f").write_text("y")
        self.mounts.write_text("proc /proc proc rw 0 0\n")
        with sq.pin_work_dir(self.work) as pin:
            td = sq.teardown_work_dir(self.work, self.mounts, self.spy_umount, pin=pin)
        self.assertTrue(td["removed"], td)
        self.assertEqual(sq.judge_work_teardown(td), [])
        self.assertFalse(os.path.lexists(self.work))
        self.assert_victim_intact()

    def test_remove_pinned_tree_rejects_identity_mismatch(self) -> None:
        with sq.pin_work_dir(self.work) as pin:
            pin.ino += 1
            errors: list[str] = []
            sq.remove_pinned_tree(self.work, pin, errors)
        self.assertTrue(errors and "!= pinned" in errors[0], errors)
        self.assertTrue((self.work / "data" / "file").exists())

    def test_remove_pinned_tree_refuses_to_cross_a_mount(self) -> None:
        real_stat = os.stat

        def fake_stat(path: Any, *a: Any, **kw: Any) -> Any:
            res = real_stat(path, *a, **kw)
            if path == "data" and kw.get("dir_fd") is not None:
                return os.stat_result((res.st_mode, res.st_ino, res.st_dev + 1, *tuple(res)[3:]))
            return res

        errors: list[str] = []
        with sq.pin_work_dir(self.work) as pin, mock.patch.object(sq.os, "stat", fake_stat):
            sq.remove_pinned_tree(self.work, pin, errors)
        self.assertTrue(any("another filesystem" in e for e in errors), errors)
        self.assertTrue((self.work / "data" / "file").exists(), "never descend into a mount")

    def test_run_local_stops_when_work_dir_is_swapped_for_a_symlink(self) -> None:
        fc = FakeCluster(self.tmp)
        empty = self.tmp / "empty-mounts"
        empty.write_text("proc /proc proc rw 0 0\n")
        moved: list[pathlib.Path] = []

        def resolver(cache: pathlib.Path, stage: pathlib.Path, kubeconfig: pathlib.Path) -> Any:
            work = stage.parent
            moved.append(work)
            work.rename(self.tmp / "moved-run")
            work.symlink_to(self.victim, target_is_directory=True)
            return fc.tools, {}

        rc, rep = run_kubeconfig_main(fc, self.tmp / "wb", resolver=resolver, mounts=empty)
        self.assertEqual((rc, rep["verdict"], rep["counts_for_gate"]), (1, "FAIL", False))
        self.assertIn("replaced by a symlink", rep["work_teardown"]["error"])
        self.assertTrue(any("work dir teardown FAILED" in f for f in rep["failures"]), rep["failures"])
        self.assertTrue(moved[0].is_symlink())
        self.assert_victim_intact()


class PreconditionedDeleteTests(TmpCase):
    """R3 P1-2: on a shared cluster every delete is UID-preconditioned on the server."""

    def state(self, fc: FakeCluster) -> dict[str, Any]:
        return json.loads(fc.state_path.read_text())

    def test_astra_race_replaced_namespace_survives_with_409(self) -> None:
        fc = FakeCluster(self.tmp, swap_ns_after_owner_read=True)
        rep = fc.run(teardown_timeout_s=0.2)
        td = rep["teardown"]
        after = self.state(fc)
        self.assertTrue(after["ns"] and after["ns"]["uid"] == "uid-replacement-B", f"replacement namespace B must survive: {after['ns']}")
        self.assertTrue(td["ownership_verified"], "the read saw UID A")
        self.assertTrue(td["delete_invoked"])
        self.assertNotIn("delete", fc.sonobuoy_cmds(), "no name-only `sonobuoy delete`")
        rbac_name = sq.run_rbac_name(rep["namespace_owner"]["run_id"])
        # Astra R6 P1-3: the refused namespace DELETE no longer leaves our
        # cluster-admin grant live; each RBAC object is deleted by its OWN UID.
        self.assertEqual(fc.raw_deletes(), [f"/apis/rbac.authorization.k8s.io/v1/clusterrolebindings/{rbac_name}",
                                            f"/apis/rbac.authorization.k8s.io/v1/clusterroles/{rbac_name}",
                                            "/api/v1/namespaces/sonobuoy"])
        self.assertEqual(td["delete"]["uid"], "uid-ours-1234")
        self.assertTrue(td["delete"]["conflict"])
        self.assertFalse(td["delete_ok"])
        self.assertIn("409 Conflict", td["delete_error"])
        self.assertEqual(after["rbac"], [], "our UID-pinned RBAC is revoked even though the namespace DELETE was refused")
        self.assertEqual((rep["verdict"], rep["counts_for_gate"]), ("FAIL", False))
        self.assertTrue(any("teardown delete" in f and "409" in f for f in rep["failures"]), rep["failures"])

    def test_rbac_replaced_after_listing_survives_with_409(self) -> None:
        fc = FakeCluster(self.tmp, swap_rbac_after_list=True)
        rep = fc.run(teardown_timeout_s=0.2)
        td = rep["teardown"]
        self.assertEqual(len(td["rbac_deletes"]), 2)
        self.assertTrue(all(not d["ok"] and d["conflict"] for d in td["rbac_deletes"]), td["rbac_deletes"])
        after = self.state(fc)
        self.assertFalse(after["ns"], "our namespace (UID precondition matched) is deleted")
        self.assertEqual(len(after["rbac"]), 2, "replacement RBAC must survive")
        self.assertEqual((rep["verdict"], rep["counts_for_gate"]), ("FAIL", False))

    def test_rbac_predating_our_claim_is_never_deleted(self) -> None:
        fc = FakeCluster(self.tmp, rbac_created="2026-12-04T23:59:59Z")
        rep = fc.run(teardown_timeout_s=0.2)
        td = rep["teardown"]
        # Astra R8 P1-5: our recorded claims stay live (not provably ours, never
        # deleted), so the namespace DELETE is skipped: no replacement namespace
        # can ever inherit the grant.
        self.assertEqual(fc.raw_deletes(), [])
        self.assertTrue(td["delete"].get("skipped"), td)
        self.assertTrue(self.state(fc)["ns"], "namespace kept while our grant is not proven gone")
        self.assertEqual(len(td["rbac_refused"]), 2)
        self.assertEqual(len(self.state(fc)["rbac"]), 2)
        self.assertEqual((rep["verdict"], rep["counts_for_gate"]), ("FAIL", False))

    def test_owned_rbac_requires_kind_name_uid_labels_and_time(self) -> None:
        rid = "a" * 24
        owner = {
            "uid": "u",
            "run_id": rid,
            "created": 100.0,
            "rbac": [
                {"kind": "ClusterRole", "name": "sonobuoy-serviceaccount-sonobuoy", "uid": "r1"},
                {"kind": "ClusterRoleBinding", "name": "sonobuoy-serviceaccount-sonobuoy", "uid": "r2"},
            ],
        }

        def obj(**kw: Any) -> dict[str, Any]:
            kind = kw.pop("kind", "ClusterRole")
            meta = {
                "name": "sonobuoy-serviceaccount-sonobuoy",
                "uid": "r1" if kind == "ClusterRole" else "r2",
                "creationTimestamp": "1970-01-01T00:01:40Z",
                "labels": {"component": "sonobuoy", "namespace": "sonobuoy", sq.RBAC_RUN_ID_KEY: rid},
                "annotations": {sq.RBAC_RUN_ID_KEY: rid},
            }
            meta.update(kw.pop("meta", {}))
            return {"kind": kind, "metadata": meta}

        ours, refused = sq.owned_rbac([obj(), obj(kind="ClusterRoleBinding")], owner)
        self.assertEqual([o["path"] for o in ours], [
            "/apis/rbac.authorization.k8s.io/v1/clusterroles/sonobuoy-serviceaccount-sonobuoy",
            "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings/sonobuoy-serviceaccount-sonobuoy"])
        self.assertEqual(refused, [])
        bad = {
            "kind": obj(kind="Role"), "no uid": obj(meta={"uid": ""}), "path name": obj(meta={"name": "../../namespaces/x"}),
            "other ns label": obj(meta={"labels": {"component": "sonobuoy", "namespace": "other", sq.RBAC_RUN_ID_KEY: rid}}),
            "no component": obj(meta={"labels": {"namespace": "sonobuoy", sq.RBAC_RUN_ID_KEY: rid}}),
            "no run_id label": obj(meta={"labels": {"component": "sonobuoy", "namespace": "sonobuoy"}}),
            "wrong run_id label": obj(meta={"labels": {"component": "sonobuoy", "namespace": "sonobuoy", sq.RBAC_RUN_ID_KEY: "b" * 24}}),
            "no run_id ann": obj(meta={"annotations": {}}),
            "foreign uid": obj(meta={"uid": "r-foreign"}),
            "unclaimed name": obj(meta={"name": "sonobuoy-other", "uid": "r1"}),
            "older": obj(meta={"creationTimestamp": "1970-01-01T00:01:39Z"}), "no time": obj(meta={"creationTimestamp": None}),
            "not object": None,
        }
        for name, o in bad.items():
            with self.subTest(name):
                ours, refused = sq.owned_rbac([o], owner)
                self.assertEqual((ours, len(refused)), ([], 1))
        for o in ({**owner, "created": None}, {**owner, "created": True}, {**owner, "rbac": None}, {**owner, "rbac": []}, None):
            self.assertEqual(sq.owned_rbac([obj()], o)[0], [])  # type: ignore[arg-type]

    def test_creation_time_parsing(self) -> None:
        self.assertEqual(sq.creation_time({"metadata": {"creationTimestamp": "1970-01-01T00:01:40Z"}}), 100)
        for bad in (None, {}, {"metadata": {"creationTimestamp": "yesterday"}}, {"metadata": {"creationTimestamp": 5}}):
            self.assertIsNone(sq.creation_time(bad))

    def test_delete_options_body(self) -> None:
        self.assertEqual(sq.delete_options("abc"), {"apiVersion": "v1", "kind": "DeleteOptions", "preconditions": {"uid": "abc"}})
        for bad in ("", None):
            with self.assertRaises(sq.GateError):
                sq.delete_options(bad)  # type: ignore[arg-type]


class MountTableBytesTests(TmpCase):
    """R3 P1-3: /proc/self/mounts is parsed as bytes split on b"\\n" only."""

    def mounts_with(self, *mount_points: bytes) -> pathlib.Path:
        path = self.tmp / "mounts.bin"
        path.write_bytes(b"proc /proc proc rw 0 0\n" + b"".join(b"tmpfs " + mp + b" tmpfs rw 0 0\n" for mp in mount_points))
        return path

    def test_astra_u2028_parent_still_detects_live_mount(self) -> None:
        for sep in ("\u2028", "\u2029", "\x0b", "\x0c", "\x1c", "\x1d", "\x1e", "\x85", "\r"):
            with self.subTest(sep=repr(sep)):
                work = self.tmp / f"par{sep}ent-{ord(sep):x}" / "rk-sonobuoy-run-x"
                (work / "data").mkdir(parents=True)
                mounts = self.mounts_with(os.fsencode(f"{work}/data"))
                self.assertEqual(sq.mounts_beneath(work, mounts), [f"{work}/data"])
                td = teardown_pinned(work, mounts, lambda mp: {"ok": True, "error": ""})
                self.assertEqual(td["unmount"]["remaining"], [f"{work}/data"])
                self.assertFalse(td["removed"])
                self.assertTrue((work / "data").is_dir(), "never delete through a live mount")

    def test_octal_escapes_are_decoded_on_bytes(self) -> None:
        work = self.tmp / "a b\tc\nd\\e" / "rk-run"
        (work / "data").mkdir(parents=True)
        esc = os.fsencode(f"{work}/data").replace(b"\\", b"\\134").replace(b" ", b"\\040").replace(b"\t", b"\\011").replace(b"\n", b"\\012")
        self.assertEqual(sq.mounts_beneath(work, self.mounts_with(esc)), [f"{work}/data"])
        self.assertEqual(sq.unescape_mount_field(b"x\\040y\\011z\\012w\\134v"), b"x y\tz\nw\\v")

    def test_non_utf8_path_bytes(self) -> None:
        work = pathlib.Path(os.fsdecode(os.fsencode(str(self.tmp)) + b"/bad\xff\xfe/rk-run"))
        (work / "data").mkdir(parents=True)
        self.assertEqual(sq.mounts_beneath(work, self.mounts_with(os.fsencode(f"{work}/data"))), [f"{work}/data"])

    def test_sibling_prefix_is_not_beneath(self) -> None:
        work = self.tmp / "rk-run"
        work.mkdir()
        self.assertEqual(sq.mounts_beneath(work, self.mounts_with(os.fsencode(f"{work}-sibling/x"))), [])


class SshKeepWorkdirTests(TmpCase):
    """R3 P1-4: --keep-workdir reaches the remote --node-local run and never counts."""

    def remote_args(self, *extra: str) -> list[str]:
        return SshExpectNodesTests.remote_args(self, *extra)  # type: ignore[arg-type]

    def test_astra_keep_workdir_is_forwarded(self) -> None:
        argv = self.remote_args("--keep-workdir")
        self.assertIn("--keep-workdir", argv)
        self.assertTrue(sq.parse_args(argv).keep_workdir)
        self.assertNotIn("--keep-workdir", self.remote_args())

    def test_run_remote_keep_workdir_never_counts(self) -> None:
        report = {"gate": sq.GATE, "verdict": "PASS", "counts_for_gate": True, "failures": []}
        rep, argv = run_remote_with(report, 0, "--keep-workdir")
        self.assertIn("--keep-workdir", argv[-1])
        self.assertEqual((rep["verdict"], rep["counts_for_gate"]), ("PASS", False))
        self.assertIn(sq.KEEP_WORKDIR_EXCLUSION, rep["gate_exclusions"])


class _FakeSshProc:
    def __init__(self, out: bytes, rc: int) -> None:
        self.stdin = open(os.devnull, "wb", buffering=0)  # noqa: SIM115 - closed by run_remote
        self.stdout = io.BytesIO(out)
        self.returncode: int | None = None
        self.pid = 2 ** 22 + 12345
        self._rc = rc

    def wait(self, timeout: float | None = None) -> int:
        self.returncode = self._rc
        return self._rc

    def poll(self) -> int | None:
        return self.returncode

    def communicate(self, timeout: float | None = None) -> tuple[bytes, None]:
        self.stdin.close()
        return self.stdout.read(), None


def run_remote_with(report: Any, rc: int, *extra: str) -> tuple[dict[str, Any], list[str]]:
    """`run_remote` against a mocked ssh that prints `report` and exits `rc`."""
    seen: list[list[str]] = []

    def popen(argv: list[str], **_kw: Any) -> _FakeSshProc:
        seen.append(argv)
        return _FakeSshProc(json.dumps(report).encode(), rc)

    args = sq.parse_args(["--ssh-host", "node", "--bin-dir", "bin", *extra])
    with mock.patch.object(sq.subprocess, "Popen", popen), mock.patch.object(sq, "write_stage_tar", lambda f, files: None):
        rep = sq.run_remote(args)
    return rep, seen[0]


class SshVerdictSealTests(TmpCase):
    """R3 P1-5/P1-6: malformed status entries fail; a non-PASS verdict never counts."""

    def test_astra_ssh_pass_report_with_exit_255_never_counts(self) -> None:
        report = {"gate": sq.GATE, "verdict": "PASS", "counts_for_gate": True, "failures": []}
        rep, _ = run_remote_with(report, 255)
        self.assertEqual((rep["verdict"], rep["counts_for_gate"]), ("FAIL", False))
        self.assertEqual(rep["remote_rc"], 255)
        self.assertIn("remote exited rc=255 despite PASS", rep["failures"])

    def test_main_ssh_exit_255_emits_non_counting_fail(self) -> None:
        report = {"gate": sq.GATE, "verdict": "PASS", "counts_for_gate": True, "failures": []}
        out = self.tmp / "report.json"

        def popen(argv: list[str], **_kw: Any) -> _FakeSshProc:
            return _FakeSshProc(json.dumps(report).encode(), 255)

        with mock.patch.object(sq.subprocess, "Popen", popen), mock.patch.object(sq, "write_stage_tar", lambda f, files: None), \
                contextlib.redirect_stdout(io.StringIO()):
            rc = sq.main(["--ssh-host", "node", "--bin-dir", "bin", "--report-out", str(out)])
        rep = json.loads(out.read_text())
        self.assertEqual((rc, rep["verdict"], rep["counts_for_gate"]), (1, "FAIL", False))

    def test_remote_fail_or_garbled_verdicts_never_count(self) -> None:
        for name, report, rc in (("fail rc1", {"verdict": "FAIL", "counts_for_gate": True}, 1),
                                 ("fail rc0", {"verdict": "FAIL", "counts_for_gate": True}, 0),
                                 ("no verdict", {"counts_for_gate": True}, 0),
                                 ("odd verdict", {"verdict": "pass", "counts_for_gate": True}, 0),
                                 ("truthy non-bool", {"verdict": "PASS", "counts_for_gate": "yes"}, 0)):
            with self.subTest(name):
                rep, _ = run_remote_with({"gate": sq.GATE, "failures": [], **report}, rc)
                self.assertIs(rep["counts_for_gate"], False)
                if name != "truthy non-bool":
                    self.assertEqual(rep["verdict"], "FAIL")
        # Astra R7 P1-4: an exit-0 remote PASS claiming `counts_for_gate: true`
        # with NO server/inventory/DaemonSet evidence is a non-counting smoke
        # PASS: the SSH wrapper never trusts the remote flag.
        rep, _ = run_remote_with({"gate": sq.GATE, "verdict": "PASS", "counts_for_gate": True, "failures": []}, 0)
        self.assertEqual((rep["verdict"], rep["counts_for_gate"]), ("PASS", False))
        self.assertIn(sq.SSH_SINGLE_NODE_EXCLUSION, rep["gate_exclusions"])

    def test_seal_report_invariant(self) -> None:
        for verdict, counts, want in (("PASS", True, True), ("PASS", 1, False), ("PASS", None, False), ("FAIL", True, False),
                                      (None, True, False), ("ERROR", True, False)):
            with self.subTest(verdict=verdict, counts=counts):
                self.assertIs(sq.seal_report({"verdict": verdict, "counts_for_gate": counts})["counts_for_gate"], want)
        rep = sq.finalize_host_report({"verdict": "FAIL", "counts_for_gate": True, "failures": ["x"]}, None,
                                      {"removed": True, "unmount": {"ok": True}})
        self.assertIs(rep["counts_for_gate"], False)

    def status_doc(self, *extra: Any) -> dict[str, Any]:
        return {"status": "complete", "plugins": [
            {"plugin": "e2e", "node": "global", "status": "complete", "result-status": "passed", "result-counts": {"passed": 3}},
            {"plugin": "systemd-logs", "node": "node-a", "status": "complete", "result-status": "passed", "result-counts": {"passed": 1}},
            *extra]}

    def test_astra_null_plugin_entry_fails(self) -> None:
        self.assertEqual(sq.judge_status(sq.summarize_status(self.status_doc()), ["node-a"]), [])
        f = sq.judge_status(sq.summarize_status(self.status_doc(None)), ["node-a"])
        self.assertTrue(f, "a null plugins[] entry must never be silently dropped")
        self.assertTrue(any("plugins[2]" in x and "malformed" in x for x in f), f)

    def test_non_object_plugin_entries_and_non_list_plugins_fail(self) -> None:
        for bad in (0, 7, "e2e", [], ["e2e"], True, 1.5):
            with self.subTest(bad=bad):
                self.assertTrue(sq.judge_status(sq.summarize_status(self.status_doc(bad)), ["node-a"]))
        for plugins in ({"e2e": {}}, "e2e", 3):
            with self.subTest(plugins=plugins):
                doc = {**self.status_doc(), "plugins": plugins}
                f = sq.judge_status(sq.summarize_status(doc), ["node-a"])
                self.assertTrue(any("want an array" in x for x in f), f)
        # judge_status itself refuses a non-dict entry handed to it directly.
        raw = {"status": "complete", "plugins": [*sq.summarize_status(self.status_doc())["plugins"], None]}
        self.assertTrue(any("plugins[2]" in x for x in sq.judge_status(raw, ["node-a"])))

    def test_e2e_flow_with_null_plugin_entry_fails(self) -> None:
        fc = FakeCluster(self.tmp)
        fc.scenario["status"]["plugins"].append(None)
        fc.save()
        rep = fc.run()
        self.assertEqual((rep["verdict"], rep["counts_for_gate"]), ("FAIL", False))
        self.assertTrue(any("plugins[2]" in f for f in rep["failures"]), rep["failures"])


# ---------------------------------------------------------------------------
# Astra R4: shared-cluster RBAC ownership, open-FD WorkDirPin, per-unmount
# identity re-check, and same-filesystem bind mount mnt_id guard
# ---------------------------------------------------------------------------


class AstraR4SharedRbacOwnershipTests(TmpCase):
    """R4 P1-1: shared-cluster cleanup deletes ONLY run-owned RBAC objects."""

    def state(self, fc: FakeCluster) -> dict[str, Any]:
        return json.loads(fc.state_path.read_text())

    def test_astra_r4_p1_1_foreign_clusterrole_postdating_claim_never_owned_or_deleted(self) -> None:
        rid = "a" * 24
        owner = {
            "uid": "uid-ours-ns",
            "run_id": rid,
            "created": 100.0,
            "rbac": [
                {"kind": "ClusterRole", "name": sq.SONOBUOY_RBAC_NAME, "uid": "uid-ours-cr"},
                {"kind": "ClusterRoleBinding", "name": sq.SONOBUOY_RBAC_NAME, "uid": "uid-ours-crb"},
            ],
        }
        # Exact Astra R4 regression vector: foreign UID, both Sonobuoy labels,
        # and creationTimestamp = claim_time + 1s.
        foreign_cr = {
            "kind": "ClusterRole",
            "metadata": {
                "name": "foreign-controller-sonobuoy",
                "uid": "uid-foreign-controller-1",
                "labels": {"component": "sonobuoy", "namespace": "sonobuoy"},
                "creationTimestamp": "1970-01-01T00:01:41Z",
            },
        }
        # Even a same-name foreign ClusterRole forging our run-id label/annotation
        # with a foreign UID and creationTimestamp = claim_time + 1s MUST be refused.
        forged_same_name = {
            "kind": "ClusterRole",
            "metadata": {
                "name": sq.SONOBUOY_RBAC_NAME,
                "uid": "uid-foreign-same-name-2",
                "labels": {"component": "sonobuoy", "namespace": "sonobuoy", sq.RBAC_RUN_ID_KEY: rid},
                "annotations": {sq.RBAC_RUN_ID_KEY: rid},
                "creationTimestamp": "1970-01-01T00:01:41Z",
            },
        }
        ours_cr = {
            "kind": "ClusterRole",
            "metadata": {
                "name": sq.SONOBUOY_RBAC_NAME,
                "uid": "uid-ours-cr",
                "labels": {"component": "sonobuoy", "namespace": "sonobuoy", sq.RBAC_RUN_ID_KEY: rid},
                "annotations": {sq.RBAC_RUN_ID_KEY: rid},
                "creationTimestamp": "1970-01-01T00:01:40Z",
            },
        }
        ours, refused = sq.owned_rbac([foreign_cr, forged_same_name, ours_cr], owner)
        self.assertEqual([o["uid"] for o in ours], ["uid-ours-cr"])
        self.assertEqual(len(refused), 2, refused)
        self.assertTrue(any("foreign-controller-sonobuoy" in r for r in refused), refused)
        self.assertTrue(any("uid-foreign-same-name-2" in r for r in refused), refused)

    def test_astra_r4_p1_1_e2e_foreign_controller_rbac_created_after_claim_survives(self) -> None:
        fc = FakeCluster(self.tmp, foreign_same_ns_rbac=True)
        rep = fc.run(teardown_timeout_s=0.2)
        run_args = fc.calls("sonobuoy")[1]
        self.assertIn("--rbac=Disable", run_args, "shared cluster must disable Sonobuoy's unlabeled RBAC creation")
        # Pre-created RBAC manifests match Sonobuoy v0.57.5, use a run-specific name, and carry our run-id.
        rid = rep["namespace_owner"]["run_id"]
        rbac_name = sq.run_rbac_name(rid)
        cr_doc = json.loads((self.tmp / "work" / "sonobuoy-clusterrole.json").read_text())
        crb_doc = json.loads((self.tmp / "work" / "sonobuoy-clusterrolebinding.json").read_text())
        self.assertEqual(cr_doc["metadata"]["name"], rbac_name)
        self.assertEqual(crb_doc["metadata"]["name"], rbac_name)
        self.assertEqual(crb_doc["roleRef"]["name"], rbac_name)
        self.assertEqual(cr_doc["metadata"]["labels"][sq.RBAC_RUN_ID_KEY], rid)
        self.assertEqual(cr_doc["metadata"]["annotations"][sq.RBAC_RUN_ID_KEY], rid)
        self.assertEqual(crb_doc["metadata"]["labels"][sq.RBAC_RUN_ID_KEY], rid)
        self.assertEqual(crb_doc["subjects"], [{"kind": "ServiceAccount", "name": "sonobuoy-serviceaccount", "namespace": "sonobuoy"}])
        # Only our claimed namespace and our 2 claimed RBAC objects were deleted;
        # the foreign controller's ClusterRole (created at claim_time + 1s) MUST survive!
        self.assertEqual(fc.raw_deletes(), [
            f"/apis/rbac.authorization.k8s.io/v1/clusterrolebindings/{rbac_name}",
            f"/apis/rbac.authorization.k8s.io/v1/clusterroles/{rbac_name}",
            "/api/v1/namespaces/sonobuoy",
        ])
        after = self.state(fc)
        self.assertFalse(after["ns"])
        self.assertEqual(after["rbac"], ["clusterrole.rbac.authorization.k8s.io/foreign-controller-sonobuoy"])
        td = rep["teardown"]
        self.assertFalse(td["delete_ok"])
        self.assertTrue(any("foreign-controller-sonobuoy" in r for r in td["rbac_refused"]), td["rbac_refused"])
        self.assertEqual((rep["verdict"], rep["counts_for_gate"]), ("FAIL", False))

    def test_astra_r4_p1_1_e2e_rbac_claim_race_never_runs_or_deletes_foreign_rbac(self) -> None:
        # Case 1: ClusterRole create loses race (409 AlreadyExists).
        fc1 = FakeCluster(pathlib.Path(tempfile.mkdtemp(dir=self.tmp)), race_create_rbac="ClusterRole")
        rep1 = fc1.run(teardown_timeout_s=0.2)
        rbac_name1 = sq.run_rbac_name(rep1["namespace_owner"]["run_id"])
        self.assertNotIn("run", fc1.sonobuoy_cmds())
        self.assertEqual(fc1.raw_deletes(), ["/api/v1/namespaces/sonobuoy"], "only our claimed namespace deleted, never foreign ClusterRole")
        after1 = self.state(fc1)
        self.assertFalse(after1["ns"])
        self.assertEqual(after1["rbac"], [f"clusterrole.rbac.authorization.k8s.io/{rbac_name1}"])
        self.assertEqual((rep1["verdict"], rep1["counts_for_gate"]), ("FAIL", False))

        # Case 2: ClusterRole succeeds, ClusterRoleBinding loses race (409 AlreadyExists).
        fc2 = FakeCluster(pathlib.Path(tempfile.mkdtemp(dir=self.tmp)), race_create_rbac="ClusterRoleBinding")
        rep2 = fc2.run(teardown_timeout_s=0.2)
        rbac_name2 = sq.run_rbac_name(rep2["namespace_owner"]["run_id"])
        self.assertNotIn("run", fc2.sonobuoy_cmds())
        self.assertEqual(fc2.raw_deletes(), [
            f"/apis/rbac.authorization.k8s.io/v1/clusterroles/{rbac_name2}",
            "/api/v1/namespaces/sonobuoy",
        ], "only our claimed namespace + ClusterRole deleted, never foreign ClusterRoleBinding")
        after2 = self.state(fc2)
        self.assertFalse(after2["ns"])
        self.assertEqual(after2["rbac"], [f"clusterrolebinding.rbac.authorization.k8s.io/{rbac_name2}"])
        self.assertEqual((rep2["verdict"], rep2["counts_for_gate"]), ("FAIL", False))

    def test_astra_r4_p1_1_stripped_label_or_replaced_rbac_is_refused(self) -> None:
        for flag in ("strip_rbac_run_id", "replace_rbac_same_name"):
            with self.subTest(flag=flag):
                fc = FakeCluster(pathlib.Path(tempfile.mkdtemp(dir=self.tmp)), **{flag: True})
                rep = fc.run(teardown_timeout_s=0.2)
                self.assertEqual((rep["verdict"], rep["counts_for_gate"]), ("FAIL", False))
                self.assertFalse(rep["teardown"]["delete_ok"])
                self.assertTrue(rep["teardown"]["rbac_refused"], rep["teardown"])
                after = self.state(fc)
                self.assertTrue(after["rbac"], "refused RBAC must survive")

    def test_astra_r4_p1_1_exclusive_cluster_keeps_default_rbac(self) -> None:
        fc = FakeCluster(self.tmp)
        self.assertNotIn("--rbac=Disable", sq.sonobuoy_run_args(fc.tools, 60))
        self.assertIn("--rbac=Disable", sq.sonobuoy_run_args(fc.tools, 60, disable_rbac=True))
        rep = fc.run(exclusive_cluster=True)
        self.assertEqual(rep["verdict"], "PASS", rep["failures"])
        self.assertNotIn("--rbac=Disable", fc.calls("sonobuoy")[1])


class AstraR4WorkDirPinAndMountTests(TmpCase):
    """R4 P1-4 (open-FD WorkDirPin), P1-2 (per-unmount re-check), P1-3 (same-fs bind mount mnt_id)."""

    def setUp(self) -> None:
        super().setUp()
        self.base = self.tmp / "base"
        self.work = self.base / "rk-sonobuoy-run-r4"
        (self.work / "data" / "rootfs").mkdir(parents=True)
        (self.work / "data" / "precious").write_text("keep-bind-mount-data")
        self.victim = self.tmp / "victim"
        (self.victim / "data").mkdir(parents=True)
        (self.victim / "precious").write_text("keep-victim")
        self.mounts = self.tmp / "mounts"
        self.umounted: list[str] = []

    def spy_umount(self, mp: str) -> dict[str, Any]:
        self.umounted.append(mp)
        return {"ok": True, "error": ""}

    def test_astra_r4_p1_4_pin_holds_open_directory_fds_until_close(self) -> None:
        pin = sq.pin_work_dir(self.work)
        try:
            self.assertFalse(pin.closed)
            self.assertGreaterEqual(pin.dir_fd, 0)
            self.assertGreaterEqual(pin.parent_fd, 0)
            for fd in (pin.dir_fd, pin.parent_fd):
                self.assertTrue(stat.S_ISDIR(os.fstat(fd).st_mode))
                self.assertTrue(fcntl.fcntl(fd, fcntl.F_GETFD) & fcntl.FD_CLOEXEC, "pinned fds must be O_CLOEXEC")
            self.assertEqual(sq.fd_mount_id(pin.dir_fd), pin.mnt_id)
            self.assertEqual(sq.fd_canonical_path(pin.dir_fd), str(self.work.resolve(strict=True)))
            saved_dir_fd, saved_parent_fd = pin.dir_fd, pin.parent_fd
            # Removing the directory while dir_fd is open keeps its inode alive (st_nlink == 0)
            # so the kernel cannot reuse its inode number for a replacement directory.
            shutil.rmtree(self.work)
            self.work.mkdir()
            self.assertEqual(os.fstat(saved_dir_fd).st_nlink, 0)
            self.assertNotEqual(os.lstat(self.work).st_ino, pin.ino)
        finally:
            pin.close()
        self.assertTrue(pin.closed)
        for fd in (saved_dir_fd, saved_parent_fd):
            with self.assertRaises(OSError):
                os.fstat(fd)

    def test_astra_r4_p1_4_detects_replacement_even_with_mocked_inode_recycling(self) -> None:
        self.mounts.write_text(f"tmpfs {self.work}/data tmpfs rw 0 0\n")
        with sq.pin_work_dir(self.work) as pin:
            orig_dev, orig_ino = pin.dev, pin.ino
            # Delete original dir and recreate a replacement at the same path.
            shutil.rmtree(self.work)
            self.work.mkdir()
            (self.work / "other-run").write_text("do-not-delete")
            real_lstat = os.lstat
            real_stat = os.stat

            def recycle_lstat(p: Any, *a: Any, **kw: Any) -> Any:
                res = real_lstat(p, *a, **kw)
                if os.fspath(p) == os.fspath(self.work):
                    return os.stat_result((res.st_mode, orig_ino, orig_dev, *tuple(res)[3:]))
                return res

            def recycle_stat(p: Any, *a: Any, **kw: Any) -> Any:
                res = real_stat(p, *a, **kw)
                if p == pin.basename and kw.get("dir_fd") == pin.parent_fd:
                    return os.stat_result((res.st_mode, orig_ino, orig_dev, *tuple(res)[3:]))
                return res

            with mock.patch.object(sq.os, "lstat", recycle_lstat), mock.patch.object(sq.os, "stat", recycle_stat):
                problem = sq.work_identity_problem(self.work, pin)
                self.assertTrue(problem, "open dir_fd must detect replacement even if (st_dev, st_ino) were recycled")
                self.assertIn("unlinked", problem)
                td = sq.teardown_work_dir(self.work, self.mounts, self.spy_umount, pin=pin)
            self.assertEqual(self.umounted, [])
            self.assertFalse(td["removed"])
            self.assertEqual((self.work / "other-run").read_text(), "do-not-delete")
            self.assertTrue(sq.judge_work_teardown(td))

    def test_astra_r4_p1_2_swap_after_first_of_two_mounts_blocks_second_unmount(self) -> None:
        m1 = f"{self.work}/data/rootfs"
        m2 = f"{self.work}/data"
        self.mounts.write_text(f"proc /proc proc rw 0 0\ntmpfs {m2} tmpfs rw 0 0\noverlay {m1} overlay rw 0 0\n")
        with sq.pin_work_dir(self.work) as pin:
            def umount_then_swap(mp: str) -> dict[str, Any]:
                self.umounted.append(mp)
                self.mounts.write_text(f"proc /proc proc rw 0 0\ntmpfs {m2} tmpfs rw 0 0\n")
                # Swap the work directory for a symlink to victim right after the FIRST unmount!
                self.work.rename(self.tmp / "moved-aside")
                self.work.symlink_to(self.victim, target_is_directory=True)
                return {"ok": True, "error": ""}

            with mock.patch.object(sq, "remove_pinned_tree") as rm_pinned:
                td = sq.teardown_work_dir(self.work, self.mounts, umount_then_swap, pin=pin)
            rm_pinned.assert_not_called()
            self.assertEqual(self.umounted, [m1], "second unmount MUST be blocked after work-dir swap")
            self.assertFalse(td["unmount"]["ok"])
            self.assertEqual(td["unmount"].get("aborted_mount"), m2)
            self.assertIn("identity changed before unmounting", td["unmount"]["error"])
            self.assertFalse(td["removed"])
            self.assertEqual((self.victim / "precious").read_text(), "keep-victim")
            self.assertTrue(sq.judge_work_teardown(td))

    def test_astra_r4_p1_2_subcomponent_swapped_for_symlink_blocks_second_unmount(self) -> None:
        (self.work / "a" / "sub" / "deeper").mkdir(parents=True)
        (self.work / "b" / "sub").mkdir(parents=True)
        m1 = f"{self.work}/a/sub/deeper"  # strictly longer -> always unmounted first
        m2 = f"{self.work}/b/sub"
        self.mounts.write_text(f"tmpfs {m1} tmpfs rw 0 0\ntmpfs {m2} tmpfs rw 0 0\n")
        with sq.pin_work_dir(self.work) as pin:
            def umount_then_swap_b(mp: str) -> dict[str, Any]:
                self.umounted.append(mp)
                if mp == m1:
                    shutil.rmtree(self.work / "b")
                    (self.work / "b").symlink_to(self.victim, target_is_directory=True)
                return {"ok": True, "error": ""}

            td = sq.teardown_work_dir(self.work, self.mounts, umount_then_swap_b, pin=pin)
            self.assertEqual(self.umounted, [m1], f"second unmount through symlinked subdir must be blocked: {self.umounted}")
            self.assertFalse(td["unmount"]["ok"])
            self.assertEqual(td["unmount"].get("aborted_mount"), m2)
            self.assertIn("symlink", td["unmount"]["error"])
            self.assertFalse(td["removed"])
            self.assertEqual((self.victim / "precious").read_text(), "keep-victim")

    def test_astra_r4_p1_2_mnt_id_change_blocks_second_unmount(self) -> None:
        m1 = f"{self.work}/data/rootfs"
        m2 = f"{self.work}/data"
        self.mounts.write_text(f"tmpfs {m2} tmpfs rw 0 0\noverlay {m1} overlay rw 0 0\n")
        real_fd_mount_id = sq.fd_mount_id
        changed = {"flag": False}

        def shifting_mnt_id(fd: int) -> int:
            mid = real_fd_mount_id(fd)
            return mid + 7 if changed["flag"] else mid

        with sq.pin_work_dir(self.work) as pin, mock.patch.object(sq, "fd_mount_id", shifting_mnt_id):
            def umount_then_shift(mp: str) -> dict[str, Any]:
                self.umounted.append(mp)
                changed["flag"] = True
                return {"ok": True, "error": ""}

            td = sq.teardown_work_dir(self.work, self.mounts, umount_then_shift, pin=pin)
            self.assertEqual(self.umounted, [m1], "second unmount must be blocked if pinned mnt_id changes")
            self.assertFalse(td["unmount"]["ok"])
            self.assertEqual(td["unmount"].get("aborted_mount"), m2)
            self.assertIn("mnt_id", td["unmount"]["error"])
            self.assertFalse(td["removed"])

    def test_astra_r4_p1_3_same_st_dev_distinct_mnt_id_child_not_descended_or_deleted(self) -> None:
        # Exact Astra R4 P1-3 regression vector: child directory on the SAME filesystem
        # (identical st_dev) with a DISTINCT Linux mount ID (same-fs bind mount).
        self.mounts.write_text("proc /proc proc rw 0 0\n")
        data_ino = os.lstat(self.work / "data").st_ino
        real_fd_mount_id = sq.fd_mount_id

        def fake_fd_mount_id(fd: int) -> int:
            mid = real_fd_mount_id(fd)
            if os.fstat(fd).st_ino == data_ino:
                return mid + 1  # same st_dev, distinct mnt_id (bind mount!)
            return mid

        with sq.pin_work_dir(self.work) as pin, mock.patch.object(sq, "fd_mount_id", fake_fd_mount_id):
            # Confirm st_dev is genuinely identical between parent and child.
            self.assertEqual(os.lstat(self.work / "data").st_dev, pin.dev)
            td = sq.teardown_work_dir(self.work, self.mounts, self.spy_umount, pin=pin)
        self.assertFalse(td["removed"])
        self.assertIn("different mount ID", td["error"])
        self.assertEqual((self.work / "data" / "precious").read_text(), "keep-bind-mount-data",
                         "must NOT descend into or delete contents of a same-fs bind mount")
        self.assertTrue(sq.judge_work_teardown(td))

    def test_astra_r4_p1_3_unreadable_mnt_id_fails_closed(self) -> None:
        self.mounts.write_text("proc /proc proc rw 0 0\n")
        data_ino = os.lstat(self.work / "data").st_ino
        real_fd_mount_id = sq.fd_mount_id

        def fail_child_mnt_id(fd: int) -> int:
            if os.fstat(fd).st_ino == data_ino:
                raise OSError("fdinfo unreadable")
            return real_fd_mount_id(fd)

        with sq.pin_work_dir(self.work) as pin, mock.patch.object(sq, "fd_mount_id", fail_child_mnt_id):
            td = sq.teardown_work_dir(self.work, self.mounts, self.spy_umount, pin=pin)
        self.assertFalse(td["removed"])
        self.assertIn("cannot read mnt_id", td["error"])
        self.assertEqual((self.work / "data" / "precious").read_text(), "keep-bind-mount-data")
        self.assertTrue(sq.judge_work_teardown(td))

    def test_astra_r4_p1_3_fd_mount_id_rejects_bad_fd(self) -> None:
        for bad in (-1, True, "5"):
            with self.assertRaises(OSError):
                sq.fd_mount_id(bad)  # type: ignore[arg-type]


# ---------------------------------------------------------------------------
# Astra R5: direct RBAC claim reconciliation, authoritative create UID,
# fail-closed ENOENT + pinned-FD umount2, trusted parent mkdir+open,
# and run-specific ClusterRole/ClusterRoleBinding names
# ---------------------------------------------------------------------------


class AstraR5SharedRbacReconciliationAndNamingTests(TmpCase):
    """R5 P1-1 (direct claim reconciliation), P1-2 (authoritative create UID),
    and P1-5 (run-specific ClusterRole/ClusterRoleBinding names)."""

    def state(self, fc: FakeCluster) -> dict[str, Any]:
        return json.loads(fc.state_path.read_text())

    def test_astra_r5_p1_1_stripped_component_label_reconciled_refused_and_fails_verification(self) -> None:
        for name, override in (
            ("strip component from ClusterRole", {"strip_rbac_component": "ClusterRole"}),
            ("strip component from ClusterRoleBinding", {"strip_rbac_component": "ClusterRoleBinding"}),
            ("strip component from both", {"strip_rbac_component": True}),
            ("strip all labels from both", {"strip_rbac_all_labels": True}),
        ):
            with self.subTest(name):
                fc = FakeCluster(pathlib.Path(tempfile.mkdtemp(dir=self.tmp)), **override)
                rep = fc.run(teardown_timeout_s=0.2)
                rid = rep["namespace_owner"]["run_id"]
                rbac_name = sq.run_rbac_name(rid)
                td = rep["teardown"]
                self.assertFalse(td["delete_ok"], f"must NEVER report delete_ok=True with stripped claimed RBAC: {td}")
                self.assertFalse(td["verified"], f"must NEVER report verified=True with live claimed RBAC: {td}")
                self.assertTrue(td["rbac_refused"], f"mismatched claimed RBAC must be refused: {td}")
                self.assertTrue(
                    any(rbac_name in item for item in td["leftovers"]),
                    f"direct kind+name footprint check must detect live unlabeled claimed RBAC: {td['leftovers']}",
                )
                after = self.state(fc)
                # Astra R8 P1-5: the refused claimed RBAC stays live, so the
                # namespace DELETE is skipped (never orphan a live grant).
                self.assertTrue(after["ns"], "namespace kept while our claimed RBAC is still live")
                self.assertTrue(td["delete"].get("skipped"), td)
                self.assertNotIn("/api/v1/namespaces/sonobuoy", fc.raw_deletes())
                self.assertTrue(
                    any(rbac_name in r for r in after["rbac"]),
                    f"refused claimed RBAC must NOT be deleted: {after['rbac']}",
                )
                self.assertEqual((rep["verdict"], rep["counts_for_gate"]), ("FAIL", False))

    def test_astra_r5_p1_1_sonobuoy_footprint_direct_get_finds_unlabeled_claimed_rbac(self) -> None:
        fc = FakeCluster(self.tmp)
        unlabeled = "clusterrole.rbac.authorization.k8s.io/sonobuoy-serviceaccount-sonobuoy-abcdef012345"
        fc.set_state(
            rbac=[unlabeled],
            rbac_meta={unlabeled: {"uid": "u-1", "labels": {}, "annotations": {}, "created": "2026-12-05T00:00:01Z"}},
        )
        with mock.patch.dict(os.environ, {"FAKE_SCENARIO": str(fc.scenario_path)}):
            # Selector-only query misses the unlabeled object (proving fail-before):
            fp_selector_only = sq.sonobuoy_footprint(fc.tools)
            self.assertEqual(fp_selector_only["cluster_rbac"], [])
            # Reconciling recorded claims directly by kind+name MUST find it:
            fp_reconciled = sq.sonobuoy_footprint(
                fc.tools,
                claimed_rbac=[{"kind": "ClusterRole", "name": "sonobuoy-serviceaccount-sonobuoy-abcdef012345", "uid": "u-1"}],
            )
            self.assertEqual(fp_reconciled["cluster_rbac"], [unlabeled])
            # Malformed claim record fails closed:
            with self.assertRaises(sq.GateError):
                sq.sonobuoy_footprint(fc.tools, claimed_rbac=[{"kind": "BadKind", "name": "x"}])

    def test_astra_r5_p1_2_create_without_marker_and_get_different_uid_fails_without_recording(self) -> None:
        for field in ("label", "annotation"):
            for target_kind in ("ClusterRole", "ClusterRoleBinding"):
                with self.subTest(field=field, target_kind=target_kind):
                    fc = FakeCluster(
                        pathlib.Path(tempfile.mkdtemp(dir=self.tmp)),
                        create_rbac_omit_marker={"kind": target_kind, "field": field},
                        swap_rbac_uid_after_create=target_kind,
                    )
                    rep = fc.run(teardown_timeout_s=0.2)
                    self.assertNotIn("run", fc.sonobuoy_cmds(), "must abort claim immediately without running sonobuoy")
                    owner = rep["namespace_owner"]
                    self.assertFalse(
                        any(r.get("kind") == target_kind for r in owner["rbac"]),
                        f"must NEVER record swapped UID B for {target_kind}: {owner['rbac']}",
                    )
                    self.assertFalse(
                        any("uid-swapped-B" in str(r.get("uid")) for r in owner["rbac"]),
                        f"swapped UID B leaked into owner['rbac']: {owner['rbac']}",
                    )
                    after = self.state(fc)
                    # Astra R8 P1-4/P1-5: the unconfirmed create intent is
                    # unresolved, so the namespace DELETE is skipped.
                    self.assertTrue(after["ns"], "namespace kept while an RBAC create intent is unresolved")
                    self.assertTrue(rep["teardown"]["unresolved_rbac"], rep["teardown"])
                    self.assertTrue(any("unresolved_rbac" in f for f in rep["failures"]), rep["failures"])
                    rbac_name = sq.run_rbac_name(owner["run_id"])
                    prefix = "clusterrole.rbac.authorization.k8s.io" if target_kind == "ClusterRole" else "clusterrolebinding.rbac.authorization.k8s.io"
                    self.assertEqual(
                        after["rbac"],
                        [f"{prefix}/{rbac_name}"],
                        f"swapped foreign UID B ({target_kind}) must survive untouched; earlier confirmed claim cleaned up",
                    )
                    self.assertEqual((rep["verdict"], rep["counts_for_gate"]), ("FAIL", False))
                    self.assertTrue(
                        any("follow-up GET did not confirm the same UID" in f for f in rep["failures"]),
                        rep["failures"],
                    )

    def test_astra_r5_p1_2_create_without_uid_fails_immediately_without_recording(self) -> None:
        fc = FakeCluster(
            self.tmp,
            create_rbac_omit_marker={"kind": "ClusterRole", "field": "uid"},
        )
        rep = fc.run(teardown_timeout_s=0.2)
        self.assertNotIn("run", fc.sonobuoy_cmds())
        self.assertEqual(rep["namespace_owner"]["rbac"], [])
        self.assertEqual(fc.raw_deletes(), [], "unresolved create intent: namespace DELETE skipped (Astra R8 P1-5)")
        self.assertTrue(rep["teardown"]["unresolved_rbac"], rep["teardown"])
        self.assertEqual((rep["verdict"], rep["counts_for_gate"]), ("FAIL", False))
        self.assertTrue(any("no authoritative UID" in f for f in rep["failures"]), rep["failures"])

    def test_astra_r5_p1_2_create_without_marker_same_uid_on_get_succeeds(self) -> None:
        fc = FakeCluster(
            self.tmp,
            create_rbac_omit_marker={"kind": "ClusterRole", "field": "label"},
        )
        rep = fc.run(teardown_timeout_s=0.2)
        self.assertEqual(rep["verdict"], "PASS", rep["failures"])
        self.assertEqual(len(rep["namespace_owner"]["rbac"]), 2)
        self.assertEqual(rep["namespace_owner"]["rbac"][0]["uid"], "uid-ours-clusterroles-1234")

    def test_astra_r5_p1_5_preexisting_foreign_crb_referencing_fixed_sonobuoy_role_never_activated(self) -> None:
        # Exact Astra R5 P1-5 scenario: a pre-existing UNLABELED foreign ClusterRoleBinding
        # points at the fixed name `sonobuoy-serviceaccount-sonobuoy`. Creating our run's
        # cluster-admin ClusterRole MUST use a run-specific name so this foreign binding
        # can NEVER be activated!
        fc = make_two_node(FakeCluster(self.tmp))
        foreign_crb = "clusterrolebinding.rbac.authorization.k8s.io/foreign-preexisting-binding"
        fc.set_state(
            rbac=[foreign_crb],
            rbac_meta={
                foreign_crb: {
                    "uid": "uid-foreign-preexisting-crb",
                    "labels": {},
                    "annotations": {},
                    "created": "2026-12-01T00:00:00Z",
                    "roleRef": {
                        "apiGroup": "rbac.authorization.k8s.io",
                        "kind": "ClusterRole",
                        "name": sq.SONOBUOY_RBAC_NAME,
                    },
                    "subjects": [{"kind": "ServiceAccount", "name": "untrusted", "namespace": "default"}],
                }
            },
        )
        rep = fc.run(teardown_timeout_s=0.2)
        self.assertEqual((rep["verdict"], rep["counts_for_gate"]), ("PASS", True), rep["failures"])
        rid = rep["namespace_owner"]["run_id"]
        rbac_name = sq.run_rbac_name(rid)
        self.assertNotEqual(rbac_name, sq.SONOBUOY_RBAC_NAME)
        self.assertIn(rid[:12], rbac_name)

        cr_doc = json.loads((self.tmp / "work" / "sonobuoy-clusterrole.json").read_text())
        crb_doc = json.loads((self.tmp / "work" / "sonobuoy-clusterrolebinding.json").read_text())
        self.assertEqual(cr_doc["metadata"]["name"], rbac_name)
        self.assertEqual(crb_doc["metadata"]["name"], rbac_name)
        self.assertEqual(crb_doc["roleRef"]["kind"], "ClusterRole")
        self.assertEqual(crb_doc["roleRef"]["name"], rbac_name)
        self.assertNotEqual(cr_doc["metadata"]["name"], sq.SONOBUOY_RBAC_NAME,
                            "must NEVER create fixed `sonobuoy-serviceaccount-sonobuoy` ClusterRole")
        self.assertNotEqual(crb_doc["roleRef"]["name"], sq.SONOBUOY_RBAC_NAME)

        # Verify no delete touched the foreign pre-existing ClusterRoleBinding and it survived.
        self.assertEqual(fc.raw_deletes(), [
            f"/apis/rbac.authorization.k8s.io/v1/clusterrolebindings/{rbac_name}",
            f"/apis/rbac.authorization.k8s.io/v1/clusterroles/{rbac_name}",
            "/api/v1/namespaces/sonobuoy",
        ])
        after = self.state(fc)
        self.assertFalse(after["ns"])
        self.assertEqual(after["rbac"], [foreign_crb], "pre-existing unlabeled foreign CRB must survive untouched")

    def test_astra_r5_p1_5_run_rbac_name_is_unique_per_run(self) -> None:
        r1, r2 = "1" * 24, "2" * 24
        n1, n2 = sq.run_rbac_name(r1), sq.run_rbac_name(r2)
        self.assertNotEqual(n1, n2)
        self.assertNotEqual(n1, sq.SONOBUOY_RBAC_NAME)
        self.assertEqual(sq.cluster_role_manifest(r1)["metadata"]["name"], n1)
        self.assertEqual(sq.cluster_role_binding_manifest(r1)["metadata"]["name"], n1)
        self.assertEqual(sq.cluster_role_binding_manifest(r1)["roleRef"]["name"], n1)


class AstraR5PinnedUnmountAndWorkDirCreateTests(TmpCase):
    """R5 P1-3 (fail-closed ENOENT + pinned-FD umount2) and
    R5 P1-4 (trusted parent boundary + exclusive mkdir->open without mkdtemp TOCTOU)."""

    def setUp(self) -> None:
        super().setUp()
        self.base = self.tmp / "base"
        self.base.mkdir(mode=0o700)
        self.work = self.base / "rk-sonobuoy-run-r5"
        (self.work / "data").mkdir(parents=True, mode=0o700)
        (self.work / "data" / "file").write_text("x")
        self.victim = self.tmp / "victim"
        (self.victim / "data").mkdir(parents=True, mode=0o700)
        (self.victim / "precious").write_text("keep-victim")
        self.mounts = self.tmp / "mounts"
        self.umounted: list[str] = []

    def spy_umount(self, mp: str) -> dict[str, Any]:
        self.umounted.append(mp)
        return {"ok": True, "error": ""}

    def test_astra_r5_p1_3_missing_component_enoent_aborts_with_zero_unmount_calls(self) -> None:
        for rel in ("missing/sub", "data/nonexistent"):
            with self.subTest(rel=rel):
                self.umounted.clear()
                mp = f"{self.work}/{rel}"
                self.mounts.write_text(f"proc /proc proc rw 0 0\ntmpfs {mp} tmpfs rw 0 0\n")
                with sq.pin_work_dir(self.work) as pin:
                    td = sq.teardown_work_dir(self.work, self.mounts, self.spy_umount, pin=pin)
                self.assertEqual(self.umounted, [], f"missing component {rel} MUST abort with ZERO umount calls")
                self.assertFalse(td["unmount"]["ok"])
                self.assertEqual(td["unmount"].get("aborted_mount"), mp)
                self.assertIn("cannot stat mount component", td["unmount"]["error"])
                self.assertFalse(td["removed"])
                self.assertTrue(sq.judge_work_teardown(td))

    def test_astra_r5_p1_3_target_swap_between_verification_and_invocation_aborts_before_umount(self) -> None:
        mp = f"{self.work}/data"
        self.mounts.write_text(f"tmpfs {mp} tmpfs rw 0 0\n")
        real_open_target = sq._open_mount_target_beneath_pin
        captured_fds: list[int] = []

        def open_then_swap(pin: sq.WorkDirPin, mount_point: str) -> tuple[int, str]:
            fd, err = real_open_target(pin, mount_point)
            if fd >= 0:
                captured_fds.append(fd)
                # Swap work_dir for a symlink to victim AFTER component verification
                # succeeded and BEFORE umount invocation!
                self.work.rename(self.tmp / "moved-during-unmount")
                self.work.symlink_to(self.victim, target_is_directory=True)
            return fd, err

        with sq.pin_work_dir(self.work) as pin, mock.patch.object(sq, "_open_mount_target_beneath_pin", open_then_swap):
            td = sq.teardown_work_dir(self.work, self.mounts, self.spy_umount, pin=pin)
        self.assertEqual(self.umounted, [], "swap between verification and invocation MUST produce zero umount calls")
        self.assertFalse(td["unmount"]["ok"])
        self.assertEqual(td["unmount"].get("aborted_mount"), mp)
        self.assertFalse(td["removed"])
        self.assertEqual(len(captured_fds), 1)
        with self.assertRaises(OSError, msg="pinned target_fd must be closed after abort"):
            os.fstat(captured_fds[0])
        self.assertEqual((self.victim / "precious").read_text(), "keep-victim")
        self.assertTrue(sq.judge_work_teardown(td))

    def test_astra_r5_p1_3_default_umount_uses_open_proc_self_fd_across_symlink_swap(self) -> None:
        mp = f"{self.work}/data"
        self.mounts.write_text(f"tmpfs {mp} tmpfs rw 0 0\n")
        orig_st = os.lstat(self.work / "data")
        victim_st = os.lstat(self.victim / "data")
        self.assertNotEqual((orig_st.st_dev, orig_st.st_ino), (victim_st.st_dev, victim_st.st_ino))

        real_reverify = sq._reverify_pinned_target_fd
        seen_calls: list[tuple[bytes, int, tuple[int, int], int]] = []

        def reverify_then_swap(path: pathlib.Path, pin: sq.WorkDirPin, target_fd: int, mount_point: str) -> str:
            err = real_reverify(path, pin, target_fd, mount_point)
            if not err:
                # Kernel-window swap AFTER final re-verification and right BEFORE umount2 syscall:
                self.work.rename(self.tmp / "moved-before-syscall")
                self.work.symlink_to(self.victim, target_is_directory=True)
            return err

        def fake_libc_umount2(target: bytes, flags: int) -> tuple[int, int]:
            m = re.match(rb"^/proc/self/fd/(\d+)$", target)
            self.assertIsNotNone(m, f"umount2 must target /proc/self/fd/<fd>, got {target!r}")
            fd = int(m.group(1))  # type: ignore[union-attr]
            # Descriptor MUST still be open right now and MUST still refer to the original inode!
            st = os.fstat(fd)
            seen_calls.append((target, flags, (st.st_dev, st.st_ino), fd))
            self.mounts.write_text("")
            return 0, 0

        with sq.pin_work_dir(self.work) as pin, \
                mock.patch.object(sq, "_reverify_pinned_target_fd", reverify_then_swap), \
                mock.patch.object(sq, "_libc_umount2", fake_libc_umount2):
            td = sq.unmount_beneath(self.work, self.mounts, umount=None, pin=pin)
        self.assertEqual(len(seen_calls), 1)
        target, flags, dev_ino, fd = seen_calls[0]
        self.assertEqual(flags, sq._MNT_DETACH)
        self.assertEqual(dev_ino, (orig_st.st_dev, orig_st.st_ino),
                         "open /proc/self/fd/<fd> must stay pinned to original mount inode, NOT swapped victim")
        self.assertNotEqual(dev_ino, (victim_st.st_dev, victim_st.st_ino))
        with self.assertRaises(OSError, msg="target_fd must be closed after umount2 finishes"):
            os.fstat(fd)
        # Post-unmount identity check catches the swap too!
        self.assertFalse(td["ok"])
        self.assertIn("changed after unmounting", td["error"])

    def test_astra_r5_p1_4_replacement_before_first_lstat_is_caught(self) -> None:
        real_mkdir = os.mkdir
        real_lstat = os.lstat
        real_fstat = os.fstat
        real_fd_mount_id = sq.fd_mount_id

        # Case 1: symlink replacement between os.mkdir and os.open (BEFORE any lstat!).
        def mkdir_then_symlink(name: Any, mode: int = 0o777, *, dir_fd: int | None = None) -> None:
            real_mkdir(name, mode, dir_fd=dir_fd)
            if isinstance(name, str) and name.startswith(sq.NODE_RUN_PREFIX) and dir_fd is not None:
                os.rmdir(name, dir_fd=dir_fd)
                os.symlink(str(self.victim), name, dir_fd=dir_fd)

        with mock.patch.object(sq.os, "mkdir", mkdir_then_symlink):
            with self.assertRaises(sq.GateError):
                sq.create_and_pin_work_dir(self.base)
        self.assertEqual((self.victim / "precious").read_text(), "keep-victim")

        # Case 2: non-empty directory replacement between os.mkdir and os.open.
        def mkdir_then_populate(name: Any, mode: int = 0o777, *, dir_fd: int | None = None) -> None:
            real_mkdir(name, mode, dir_fd=dir_fd)
            if isinstance(name, str) and name.startswith(sq.NODE_RUN_PREFIX) and dir_fd is not None:
                (self.base / name / "injected").write_text("evil")

        with mock.patch.object(sq.os, "mkdir", mkdir_then_populate):
            with self.assertRaisesRegex(sq.GateError, "not empty"):
                sq.create_and_pin_work_dir(self.base)

        # Case 3: permissive mode (0o755 instead of 0o700) between os.mkdir and os.open.
        def mkdir_then_chmod(name: Any, mode: int = 0o777, *, dir_fd: int | None = None) -> None:
            real_mkdir(name, mode, dir_fd=dir_fd)
            if isinstance(name, str) and name.startswith(sq.NODE_RUN_PREFIX) and dir_fd is not None:
                os.chmod(self.base / name, 0o755)

        with mock.patch.object(sq.os, "mkdir", mkdir_then_chmod):
            with self.assertRaisesRegex(sq.GateError, "!= 0o700"):
                sq.create_and_pin_work_dir(self.base)

        # Case 4: untrusted owner UID on created dir_fd.
        created_names: list[str] = []

        def mkdir_record(name: Any, mode: int = 0o777, *, dir_fd: int | None = None) -> None:
            real_mkdir(name, mode, dir_fd=dir_fd)
            if isinstance(name, str) and name.startswith(sq.NODE_RUN_PREFIX):
                created_names.append(name)

        def foreign_fstat(fd: int) -> os.stat_result:
            st = real_fstat(fd)
            if created_names and st.st_ino == real_lstat(self.base / created_names[-1]).st_ino:
                return os.stat_result((*tuple(st)[:4], os.geteuid() + 9999, *tuple(st)[5:]))
            return st

        with mock.patch.object(sq.os, "mkdir", mkdir_record), mock.patch.object(sq.os, "fstat", foreign_fstat):
            with self.assertRaisesRegex(sq.GateError, "owned by uid"):
                sq.create_and_pin_work_dir(self.base)

        # Case 5: bind mount (mnt_id mismatch) raced between os.mkdir and os.open.
        def shifted_dir_mnt_id(fd: int) -> int:
            mid = real_fd_mount_id(fd)
            if created_names and real_fstat(fd).st_ino == real_lstat(self.base / created_names[-1]).st_ino:
                return mid + 5
            return mid

        with mock.patch.object(sq.os, "mkdir", mkdir_record), mock.patch.object(sq, "fd_mount_id", shifted_dir_mnt_id):
            with self.assertRaisesRegex(sq.GateError, "mnt_id"):
                sq.create_and_pin_work_dir(self.base)

        # Case 6: replacement right before the very first os.lstat(work).
        swapped = {"done": False}

        def swap_before_first_lstat(p: Any, *a: Any, **kw: Any) -> os.stat_result:
            ps = os.fspath(p)
            if not swapped["done"] and created_names and ps == str(self.base / created_names[-1]):
                swapped["done"] = True
                target = self.base / created_names[-1]
                target.rename(self.tmp / "moved-before-lstat")
                target.symlink_to(self.victim, target_is_directory=True)
            return real_lstat(p, *a, **kw)

        with mock.patch.object(sq.os, "mkdir", mkdir_record), mock.patch.object(sq.os, "lstat", swap_before_first_lstat):
            with self.assertRaises(sq.GateError):
                sq.create_and_pin_work_dir(self.base)
        self.assertEqual((self.victim / "precious").read_text(), "keep-victim")

    def test_astra_r5_p1_4_untrusted_parent_rejected_before_mkdir(self) -> None:
        # Group-writable, world-writable, and user-owned sticky parents MUST all be
        # rejected BEFORE os.mkdir is ever called.
        for label, mode in (("group-writable", 0o775), ("world-writable", 0o777), ("user-sticky-writable", 0o1777)):
            with self.subTest(label=label, mode=oct(mode)):
                bad_parent = self.tmp / f"bad-{label}"
                bad_parent.mkdir(mode=0o700)
                bad_parent.chmod(mode)
                with mock.patch.object(sq.os, "mkdir", side_effect=AssertionError("must not mkdir in untrusted parent")):
                    with self.assertRaisesRegex(sq.GateError, "writable"):
                        sq.create_and_pin_work_dir(bad_parent)
                self.assertEqual(list(bad_parent.iterdir()), [])

        # Untrusted owner UID on parent component MUST be rejected before mkdir.
        base_ino = os.lstat(self.base).st_ino
        real_fstat = os.fstat

        def untrusted_parent_fstat(fd: int) -> os.stat_result:
            st = real_fstat(fd)
            if st.st_ino == base_ino:
                return os.stat_result((*tuple(st)[:4], os.geteuid() + 4321, *tuple(st)[5:]))
            return st

        with mock.patch.object(sq.os, "fstat", untrusted_parent_fstat), \
                mock.patch.object(sq.os, "mkdir", side_effect=AssertionError("must not mkdir in untrusted-uid parent")):
            with self.assertRaisesRegex(sq.GateError, "untrusted uid"):
                sq.create_and_pin_work_dir(self.base)

        # Broken symlink parent MUST be rejected even with create_base=True.
        broken = self.tmp / "broken-parent"
        broken.symlink_to(self.tmp / "nonexistent-target")
        with mock.patch.object(sq.os, "mkdir", side_effect=AssertionError("must not mkdir through broken symlink")):
            with self.assertRaises(sq.GateError):
                sq.create_and_pin_work_dir(broken, create_base=True)

    def test_astra_r5_p1_4_run_local_uses_create_and_pin_never_mkdtemp_and_rejects_untrusted_workdir(self) -> None:
        fc = FakeCluster(self.tmp)
        # 1. Untrusted world-writable --work-dir fails closed with zero created dirs.
        loose = self.tmp / "loose-work-parent"
        loose.mkdir(mode=0o700)
        loose.chmod(0o777)
        rc, rep = run_kubeconfig_main(fc, loose)
        self.assertEqual((rc, rep["verdict"], rep["counts_for_gate"]), (1, "FAIL", False))
        self.assertTrue(any("writable" in f for f in rep["failures"]), rep["failures"])
        self.assertEqual(list(loose.iterdir()), [], "must never create a run dir under an untrusted parent")

        # 2. Valid --work-dir succeeds WITHOUT ever calling tempfile.mkdtemp().
        fc2 = make_two_node(FakeCluster(pathlib.Path(tempfile.mkdtemp(dir=self.tmp))))
        good_parent = self.tmp / "good-work-parent"
        with mock.patch.object(sq.tempfile, "mkdtemp", side_effect=AssertionError("run_local must not use mkdtemp")):
            rc2, rep2 = run_kubeconfig_main(fc2, good_parent)
        self.assertEqual((rc2, rep2["verdict"], rep2["counts_for_gate"]), (0, "PASS", True), rep2["failures"])
        self.assertEqual(list(good_parent.iterdir()), [])


# ---------------------------------------------------------------------------
# Astra R6 P1 blockers
# ---------------------------------------------------------------------------


def ginkgo_junit(cases: list[tuple[str, str, float, str]], props: dict[str, str], where: str = "suite") -> bytes:
    """`junit_xml` plus a Ginkgo v2 `<properties>` block on the testsuite (or the root)."""
    block = "<properties>" + "".join(
        f'<property name="{k}" value="{v}"></property>' for k, v in props.items()) + "</properties>"
    xml = junit_xml(cases).decode()
    if where == "suite":
        xml = xml.replace('skipped="0">\n', 'skipped="0">\n    ' + block + "\n", 1)
    else:
        xml = xml.replace('errors="0">\n  <testsuite', 'errors="0">\n  ' + block + "\n  <testsuite", 1)
    return xml.encode()


GINKGO_OK = {"SuiteSucceeded": "true", "SuiteHasProgrammaticFocus": "false", "SpecialSuiteFailureReason": "",
             "DryRun": "false", "RandomSeed": "1733400000"}


class AstraR6DryRunJunitTests(TmpCase):
    """R6 P1-1: Ginkgo DryRun / SuiteSucceeded are judged before any case counts."""

    def judge(self, props: dict[str, str], where: str = "suite") -> list[str]:
        return sq.judge_junit(sq.summarize_junit([sq.parse_junit(ginkgo_junit(PASSING_CASES, props, where), "junit_01.xml")]))

    def test_real_ginkgo_properties_of_a_passing_suite_pass(self) -> None:
        self.assertEqual(self.judge(GINKGO_OK), [])
        self.assertEqual(self.judge({}), [], "absent markers are not a problem")

    def test_astra_dry_run_true_is_rejected(self) -> None:
        for where in ("suite", "root"):
            for value in ("true", "True", "1"):
                with self.subTest(where=where, value=value):
                    got = self.judge({**GINKGO_OK, "DryRun": value}, where)
                    self.assertTrue(any("DryRun" in f and "dry run" in f for f in got), got)
        summary = sq.summarize_junit([sq.parse_junit(ginkgo_junit(PASSING_CASES, {**GINKGO_OK, "DryRun": "true"}), "j")])
        self.assertTrue(summary["suite_markers"], "recorded before testcase counting")

    def test_astra_suite_succeeded_false_is_rejected(self) -> None:
        for where in ("suite", "root"):
            with self.subTest(where=where):
                got = self.judge({**GINKGO_OK, "SuiteSucceeded": "false"}, where)
                self.assertTrue(any("SuiteSucceeded" in f and "suite failed" in f for f in got), got)

    def test_failure_reason_and_unparseable_markers_fail_closed(self) -> None:
        for props, needle in (({"SpecialSuiteFailureReason": "Interrupted by User"}, "SpecialSuiteFailureReason"),
                              ({"DryRun": "maybe"}, "not a boolean"), ({"SuiteSucceeded": "perhaps"}, "not a boolean")):
            with self.subTest(props=props):
                got = self.judge({**GINKGO_OK, **props})
                self.assertTrue(any(needle in f for f in got), got)

    def test_summary_without_marker_inspection_fails_closed(self) -> None:
        summary = sq.summarize_junit([sq.parse_junit(junit_xml(PASSING_CASES), "j")])
        summary.pop("suite_markers")
        self.assertTrue(any("not inspected" in f for f in sq.judge_junit(summary)))

    def test_e2e_flow_dry_run_or_failed_suite_is_a_fail(self) -> None:
        for name, props in (("dry run", {**GINKGO_OK, "DryRun": "true"}), ("suite failed", {**GINKGO_OK, "SuiteSucceeded": "false"})):
            with self.subTest(name):
                fc = make_two_node(FakeCluster(pathlib.Path(tempfile.mkdtemp(dir=self.tmp)), junit=ginkgo_junit(PASSING_CASES, props)))
                rep = fc.run()
                self.assertEqual((rep["verdict"], rep["counts_for_gate"]), ("FAIL", False))
                self.assertTrue(any("JUnit suite marker" in f for f in rep["failures"]), rep["failures"])
        fc = make_two_node(FakeCluster(pathlib.Path(tempfile.mkdtemp(dir=self.tmp)), junit=ginkgo_junit(PASSING_CASES, GINKGO_OK)))
        rep = fc.run()
        self.assertEqual((rep["verdict"], rep["counts_for_gate"]), ("PASS", True), rep["failures"])


class AstraR6TwoNodeGateTests(TmpCase):
    """R6 P1-2: only >= 2 Ready nodes with DaemonSet results from >= 2 of them count."""

    def test_astra_single_node_pass_is_a_non_gate_smoke_pass(self) -> None:
        rep = FakeCluster(self.tmp).run()
        self.assertEqual((rep["verdict"], rep["counts_for_gate"]), ("PASS", False), rep["failures"])
        self.assertEqual(rep["cluster"]["node_count"], 1)
        self.assertTrue(any("single-node smoke run" in x for x in rep["gate_exclusions"]))

    def test_two_ready_nodes_with_daemonset_on_both_count(self) -> None:
        for kw in ({}, {"expect_nodes": 2}):
            with self.subTest(kw=kw):
                rep = make_two_node(FakeCluster(pathlib.Path(tempfile.mkdtemp(dir=self.tmp)))).run(**kw)
                self.assertEqual((rep["verdict"], rep["counts_for_gate"]), ("PASS", True), rep["failures"])
                self.assertNotIn("gate_exclusions", rep)

    def test_astra_missing_daemonset_result_on_second_node_never_counts(self) -> None:
        fc = FakeCluster(self.tmp, nodes=[node("node-a"), node("node-b")])  # systemd-logs only on node-a
        rep = fc.run()
        self.assertIs(rep["counts_for_gate"], False)
        self.assertTrue(any("DaemonSet succeeded on 1 Ready node(s)" in x for x in rep["gate_exclusions"]), rep.get("gate_exclusions"))
        # A failed or count-less entry on node-b is no evidence either.
        for bad in ({"status": "failed"}, {"result-counts": None}, {"result-counts": {"passed": 0}}):
            with self.subTest(bad=bad):
                fc = make_two_node(FakeCluster(pathlib.Path(tempfile.mkdtemp(dir=self.tmp))))
                fc.scenario["status"]["plugins"][-1].update(bad)
                fc.save()
                rep = fc.run()
                self.assertEqual((rep["verdict"], rep["counts_for_gate"]), ("FAIL", False))

    def test_not_ready_second_node_never_counts(self) -> None:
        fc = make_two_node(FakeCluster(self.tmp))
        fc.scenario["nodes"] = [node("node-a"), node("node-b", ready=False)]
        fc.save()
        rep = fc.run()
        self.assertIs(rep["counts_for_gate"], False)
        self.assertTrue(any("1 inventoried Ready node(s)" in x for x in rep["gate_exclusions"]), rep["gate_exclusions"])

    def test_gate_exclusions_unit(self) -> None:
        good_status = {"plugins": [{"plugin": "systemd-logs", "node": n, "status": "complete", "result_status": "passed",
                                    "result_counts": {"passed": 1}} for n in ("a", "b")]}
        ev = {"server": {"identity": "rustkube"}, "cluster": {"nodes": [{"name": "a", "ready": True}, {"name": "b", "ready": True}]},
              "status": good_status}
        self.assertEqual(sq.gate_exclusions(ev), [])
        self.assertTrue(sq.gate_exclusions({**ev, "server": {"identity": "control"}}))
        self.assertTrue(sq.gate_exclusions({**ev, "cluster": {"nodes": [{"name": "a", "ready": True}]}}))
        # Duplicate entries for one node are one node, not two.
        dup = {"plugins": [dict(good_status["plugins"][0]), dict(good_status["plugins"][0])]}
        self.assertTrue(sq.gate_exclusions({**ev, "status": dup}))
        # DaemonSet results from a node outside the inventory never count.
        foreign = {"plugins": [good_status["plugins"][0], {**good_status["plugins"][1], "node": "x"}]}
        self.assertTrue(sq.gate_exclusions({**ev, "status": foreign}))
        self.assertTrue(sq.gate_exclusions({}))


class AstraR6RbacRevocationTests(TmpCase):
    """R6 P1-3: our UID-pinned ClusterRoleBinding is revoked even when the namespace is not ours to delete."""

    def state(self, fc: FakeCluster) -> dict[str, Any]:
        return json.loads(fc.state_path.read_text())

    def rbac_paths(self, rep: dict[str, Any]) -> list[str]:
        name = sq.run_rbac_name(rep["namespace_owner"]["run_id"])
        return [f"/apis/rbac.authorization.k8s.io/v1/clusterrolebindings/{name}", f"/apis/rbac.authorization.k8s.io/v1/clusterroles/{name}"]

    def assert_grant_revoked(self, fc: FakeCluster, rep: dict[str, Any]) -> None:
        after = self.state(fc)
        self.assertEqual(after["rbac"], [], "the run's cluster-admin ClusterRoleBinding (and ClusterRole) must be gone")
        crb = [d for d in fc.raw_deletes() if "/clusterrolebindings/" in d]
        self.assertEqual(crb, [self.rbac_paths(rep)[0]])
        self.assertEqual((rep["verdict"], rep["counts_for_gate"]), ("FAIL", False))

    def test_astra_namespace_disappeared_still_revokes_rbac(self) -> None:
        fc = FakeCluster(self.tmp, drop_ns=True)
        rep = fc.run(teardown_timeout_s=0.2)
        td = rep["teardown"]
        self.assertFalse(td["ownership_verified"])
        self.assertIn("NotFound", td["delete_skipped"])
        self.assertTrue(td["rbac_revocation"]["rbac_ok"], td["rbac_revocation"])
        self.assertEqual(fc.raw_deletes(), self.rbac_paths(rep), "no namespace DELETE, only our own UID-pinned RBAC")
        self.assert_grant_revoked(fc, rep)
        self.assertTrue(td["verified"], td["leftovers"])

    def test_astra_namespace_uid_mismatch_still_revokes_rbac_and_spares_replacement(self) -> None:
        for override in ({"replace_ns": True}, {"strip_annotation": True}):
            with self.subTest(override=override):
                fc = FakeCluster(pathlib.Path(tempfile.mkdtemp(dir=self.tmp)), **override)
                rep = fc.run(teardown_timeout_s=0.2)
                td = rep["teardown"]
                self.assertFalse(td["ownership_verified"])
                self.assertIn("not ours", td["delete_skipped"])
                self.assertEqual(fc.raw_deletes(), self.rbac_paths(rep), "the replacement namespace is never deleted")
                self.assertTrue(self.state(fc)["ns"], "the replacement namespace survives")
                self.assert_grant_revoked(fc, rep)
                self.assertTrue(any("only this run's own UID-pinned RBAC was revoked" in f for f in rep["failures"]), rep["failures"])

    def test_astra_namespace_delete_conflict_or_error_still_revokes_rbac(self) -> None:
        for override in ({"swap_ns_after_owner_read": True}, {"ns_delete_rc": 1}):
            with self.subTest(override=override):
                fc = FakeCluster(pathlib.Path(tempfile.mkdtemp(dir=self.tmp)), **override)
                rep = fc.run(teardown_timeout_s=0.2)
                td = rep["teardown"]
                self.assertTrue(td["ownership_verified"])
                self.assertFalse(td["delete"]["ok"])
                self.assertEqual(fc.raw_deletes(), [*self.rbac_paths(rep), "/api/v1/namespaces/sonobuoy"])
                self.assertTrue(all(d["ok"] for d in td["rbac_deletes"]), td["rbac_deletes"])
                self.assert_grant_revoked(fc, rep)
        self.assertEqual(self.state(fc)["ns"], {"uid": "uid-ours-1234", "annotations": self.state(fc)["ns"]["annotations"]})

    def test_foreign_or_replaced_rbac_is_still_never_deleted_without_namespace(self) -> None:
        fc = FakeCluster(self.tmp, drop_ns=True, replace_rbac_same_name=True)
        rep = fc.run(teardown_timeout_s=0.2)
        rv = rep["teardown"]["rbac_revocation"]
        self.assertFalse(rv["rbac_ok"])
        self.assertTrue(any("does not match this run's recorded claim" in r for r in rv["rbac_refused"]), rv)
        self.assertNotIn("/clusterroles/", " ".join(fc.raw_deletes()), "a replaced (foreign-UID) ClusterRole is never deleted")
        self.assertTrue(any("RBAC revocation failed" in f for f in rep["failures"]), rep["failures"])


class AstraR6SignalDuringCleanupTests(TmpCase):
    """R6 P1-4: SIGTERM/SIGINT during cluster cleanup are deferred until ALL teardown completes."""

    def state(self, fc: FakeCluster) -> dict[str, Any]:
        return json.loads(fc.state_path.read_text())

    def signals(self, fc: FakeCluster) -> list[str]:
        return [a[0] for a in fc.calls("signal")]

    def test_astra_sigterm_during_cluster_cleanup_completes_namespace_and_rbac_deletion(self) -> None:
        for ops in (["ns_get"], ["ns_delete"], ["rbac_delete"], ["verify"], ["ns_get", "ns_delete", "rbac_delete", "verify"]):
            with self.subTest(ops=ops):
                fc = make_two_node(FakeCluster(pathlib.Path(tempfile.mkdtemp(dir=self.tmp)), signal_parent_on=ops))
                with cancellation_installed() as cancel:
                    rep = fc.run()  # deferred: no SystemExit inside teardown
                    self.assertIn(signal.SIGTERM, cancel.pending)
                    with self.assertRaises(SystemExit) as cm:
                        cancel.release()
                self.assertEqual(cm.exception.code, 128 + signal.SIGTERM)
                self.assertEqual(sorted(set(self.signals(fc))), sorted(ops))
                after = self.state(fc)
                self.assertEqual((after["ns"], after["rbac"]), (False, []), "namespace + RBAC must be deleted despite SIGTERM")
                self.assertEqual(len(fc.raw_deletes()), 3)
                td = rep["teardown"]
                self.assertTrue(td["delete_ok"] and td["verified"], td)

    def test_sigterm_during_namespace_claim_still_tears_the_claim_down(self) -> None:
        fc = FakeCluster(self.tmp, signal_parent_on=["ns_create"])
        with cancellation_installed():
            with self.assertRaises(SystemExit) as cm:
                fc.run()
        self.assertEqual(cm.exception.code, 128 + signal.SIGTERM)
        self.assertNotIn("run", fc.sonobuoy_cmds(), "cancelled before `sonobuoy run`")
        self.assertEqual(fc.raw_deletes(), ["/api/v1/namespaces/sonobuoy"])
        self.assertFalse(self.state(fc)["ns"], "the namespace we created is never orphaned")

    def test_astra_main_sigterm_during_cleanup_defers_until_host_cleanup_done(self) -> None:
        fc = make_two_node(FakeCluster(self.tmp, signal_parent_on=["ns_delete", "rbac_delete"]))
        base, out = self.tmp / "wb", self.tmp / "report.json"
        prev = signal.getsignal(signal.SIGTERM)
        with mock.patch.object(sq, "resolve_tools", fake_resolver(fc)), mock.patch.dict(os.environ, {"FAKE_SCENARIO": str(fc.scenario_path)}), \
                contextlib.redirect_stdout(io.StringIO()) as stdout:
            rc = sq.main(["--kubeconfig", str(fc.kubeconfig), "--work-dir", str(base), "--teardown-timeout", "2", "--report-out", str(out)])
        # Astra R7 P1-10: ONE cancelled FAIL report is published and the exit status is 128+n.
        self.assertEqual(rc, 128 + signal.SIGTERM)
        rep = json.loads(out.read_text())
        self.assertEqual(json.loads(stdout.getvalue()), rep)
        self.assertEqual((rep["verdict"], rep["counts_for_gate"], rep["cancelled"]["signal"]), ("FAIL", False, signal.SIGTERM))
        self.assertIs(signal.getsignal(signal.SIGTERM), prev, "handlers restored only after teardown")
        after = self.state(fc)
        self.assertEqual((after["ns"], after["rbac"]), (False, []))
        self.assertEqual(list(base.iterdir()), [], "host (work dir) cleanup also completed")

    def test_cancellation_state_machine(self) -> None:
        c = sq.Cancellation()
        c.install()
        try:
            c.deferring = True
            os.kill(os.getpid(), signal.SIGINT)
            os.kill(os.getpid(), signal.SIGTERM)
            for _ in range(100):
                if len(c.pending) == 2:
                    break
            self.assertEqual(c.pending, [signal.SIGINT, signal.SIGTERM])
            self.assertNotEqual(signal.getsignal(signal.SIGTERM), signal.SIG_IGN, "never SIG_IGN: children keep default dispositions")
        finally:
            with self.assertRaises(SystemExit) as cm:
                c.release()
        self.assertEqual(cm.exception.code, 128 + signal.SIGINT)
        c2 = sq.Cancellation()
        c2.install()
        try:
            with self.assertRaises(SystemExit):
                os.kill(os.getpid(), signal.SIGTERM)
                for _ in range(10 ** 6):
                    pass
            os.kill(os.getpid(), signal.SIGTERM)  # after the first raise: only recorded
            sum(range(1000))
            self.assertEqual(c2.pending, [signal.SIGTERM, signal.SIGTERM])
        finally:
            with self.assertRaises(SystemExit):
                c2.release()


class AstraR6CommandTimeoutTests(TmpCase):
    """R6 P1-5: a timeout kills the whole group and the pipe drain is bounded."""

    def test_astra_grandchild_holding_stdout_across_timeout_does_not_hang(self) -> None:
        # The leader dies on SIGTERM; a grandchild in the same group ignores
        # SIGTERM and keeps stdout open (old code: `communicate()` blocked 60 s).
        cmd = ["sh", "-c", 'echo started; (trap "" TERM; exec sleep 60) & exec sleep 60']
        with mock.patch.object(sq, "KILL_GRACE_S", 0.5), mock.patch.object(sq, "DRAIN_TIMEOUT_S", 5.0):
            res = sq.run_cmd(cmd, dict(os.environ), timeout=0.5)
        self.assertTrue(res["timed_out"])
        self.assertLess(res["duration_s"], 8.0, res)
        self.assertIn("started", res["stdout"])
        self.assertNotIn("drain_timed_out", res, "SIGKILL of the whole group closed the pipe")

    def test_astra_escaped_grandchild_holding_stdout_is_bounded_by_drain_timeout(self) -> None:
        pidfile = self.tmp / "grandchild.pid"
        prog = ("import os, sys, time\n"
                "if os.fork() == 0:\n"
                "    os.setsid()\n"
                "    open(sys.argv[1], 'w').write(str(os.getpid()))\n"
                "    time.sleep(60); os._exit(0)\n"
                "print('leader', flush=True)\n"
                "time.sleep(60)\n")
        try:
            with mock.patch.object(sq, "KILL_GRACE_S", 0.5), mock.patch.object(sq, "DRAIN_TIMEOUT_S", 1.0):
                res = sq.run_cmd([sys.executable, "-c", prog, str(pidfile)], dict(os.environ), timeout=1.0)
            self.assertTrue(res["timed_out"])
            self.assertTrue(res.get("drain_timed_out"), res)
            self.assertLess(res["duration_s"], 10.0, res)
            self.assertIsNotNone(res["rc"], "the leader was reaped")
        finally:
            for _ in range(50):
                if pidfile.exists() and pidfile.read_text():
                    with contextlib.suppress(ProcessLookupError):
                        os.kill(int(pidfile.read_text()), signal.SIGKILL)
                    break
                import time as _t
                _t.sleep(0.1)

    def test_kill_group_waits_for_the_group_not_the_leader(self) -> None:
        proc, member = self.timeout_group()
        sq._kill_group(proc, grace=0.5)
        self.assertEqual(proc.returncode, -signal.SIGTERM)
        self.assertEqual(member.wait(timeout=2), -signal.SIGKILL)
        self.assertFalse(sq._group_alive(proc.pid), "SIGKILL escalation emptied the process group")

    def test_normal_command_is_unaffected(self) -> None:
        res = sq.run_cmd(["sh", "-c", "echo out; echo err >&2"], dict(os.environ), timeout=10)
        self.assertEqual((res["rc"], res["stdout"], res["stderr"], res["timed_out"]), (0, "out\n", "err\n", False))


FAKE_SSH = r"""
import os, pathlib, sys
argv = sys.argv[1:]
i = argv.index("--")
marks = pathlib.Path(os.environ["RK_FAKE_MARKS"])
(marks / "ssh.pid").write_text(str(os.getpid()))
os.execvp("sh", ["sh", "-c", argv[i + 2]])
"""

FAKE_SUDO = r"""
import importlib.util, json, os, pathlib, sys, time
marks = pathlib.Path(os.environ["RK_FAKE_MARKS"])
argv = sys.argv[1:]
assert argv[:4] == ["-n", "python3", "-I", "-B"], argv
harness, hargs = argv[4], argv[5:]
(marks / "remote-argv.json").write_text(json.dumps(hargs))
spec = importlib.util.spec_from_file_location("staged_sq", harness)
sq = importlib.util.module_from_spec(spec)
sys.modules["staged_sq"] = sq
spec.loader.exec_module(sq)

class FakeNode:
    def __init__(self, args, run_dir):
        self.kubeconfig = run_dir / "kubeconfig"
        self.teardown = {}
    def start(self):
        return {"node_name": sq.NODE_NAME}
    def stop(self):
        (marks / "remote-teardown-begin").write_text(json.dumps(sq.CANCEL.pending))
        time.sleep(1.0)  # a slow teardown must not be cut short by further signals
        (marks / "remote-teardown-done").write_text("")
        return {}

def fake_run_gate(tools, opts, work, ev):
    (marks / "remote-started").write_text(str(os.getpid()))
    if os.environ.get("RK_FAKE_MODE") == "block":
        while True:
            time.sleep(0.05)

sq._require_node_local_root = lambda: None
sq.resolve_tools = lambda cache, stage, kubeconfig: (None, {})
sq.NodeLocalCluster = FakeNode
sq.run_gate = fake_run_gate
sq.cli(hargs)
"""


class AstraR6SshCancellationTests(TmpCase):
    """R6 P1-6: SIGTERM to the --ssh-host harness tears the remote run down before exiting."""

    def setUp(self) -> None:
        super().setUp()
        self.fakebin = self.tmp / "fakebin"
        self.fakebin.mkdir()
        for name, body in (("ssh", FAKE_SSH), ("sudo", FAKE_SUDO)):
            path = self.fakebin / name
            path.write_text(f"#!{sys.executable}\n{body}")
            path.chmod(0o700)
        self.bins = self.tmp / "bins"
        self.bins.mkdir()
        for b in sq.REQUIRED_BINS:
            (self.bins / b).write_bytes(b"\x7fELF fake " + b.encode() * 4096)
        self.marks = self.tmp / "marks"
        self.marks.mkdir()
        self.remote_tmp = self.tmp / "remote-tmp"
        self.remote_tmp.mkdir(mode=0o700)
        self.out = self.tmp / "report.json"

    def launch(self, mode: str) -> subprocess.Popen[str]:
        code = "import sys; sys.path.insert(0, sys.argv[1]); import test_sonobuoy_quick as sq; sq.cli(sys.argv[2:])"
        env = {**os.environ, "PATH": f"{self.fakebin}{os.pathsep}{os.environ.get('PATH', '')}", "TMPDIR": str(self.remote_tmp),
               "RK_FAKE_MARKS": str(self.marks), "RK_FAKE_MODE": mode}
        return subprocess.Popen([sys.executable, "-B", "-c", code, str(HERE), "--ssh-host", "node", "--bin-dir", str(self.bins),
                                 "--report-out", str(self.out), "--teardown-timeout", "5"],
                                env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, start_new_session=True)

    def wait_for(self, path: pathlib.Path, proc: subprocess.Popen[str], timeout: float = 60.0) -> None:
        import time as _t
        deadline = _t.monotonic() + timeout
        while not path.exists():
            if proc.poll() is not None or _t.monotonic() > deadline:
                out, err = proc.communicate(timeout=5)
                self.fail(f"{path.name} never appeared (rc={proc.returncode}): {err[-3000:]}")
            _t.sleep(0.05)

    def test_astra_sigterm_in_ssh_mode_runs_remote_teardown_before_exiting(self) -> None:
        proc = self.launch("block")
        try:
            self.wait_for(self.marks / "remote-started", proc)
            proc.send_signal(signal.SIGTERM)
            self.wait_for(self.marks / "remote-teardown-begin", proc, 30)
            proc.send_signal(signal.SIGTERM)  # repeated signals are deferred, never cut teardown short
            proc.send_signal(signal.SIGINT)
            out, err = proc.communicate(timeout=120)
        finally:
            if proc.poll() is None:
                os.killpg(proc.pid, signal.SIGKILL)
                proc.wait()
        self.assertEqual(proc.returncode, 128 + signal.SIGTERM, err[-3000:])
        self.assertTrue((self.marks / "remote-teardown-done").exists(), "local exited only after the remote teardown finished")
        self.assertEqual(json.loads((self.marks / "remote-teardown-begin").read_text()), [signal.SIGTERM],
                         "the remote was cancelled through its stdin lifeline")
        self.assertIn("--stdin-lifeline", json.loads((self.marks / "remote-argv.json").read_text()))
        self.assertEqual(list(self.remote_tmp.iterdir()), [], "remote stage dir and remote work dir removed")
        ssh_pid = int((self.marks / "ssh.pid").read_text())
        with self.assertRaises(ProcessLookupError):
            os.kill(ssh_pid, 0)
        # Astra R7 P1-10: a cancelled run publishes ONE cancelled FAIL report matching its exit status.
        rep = json.loads(self.out.read_text())
        self.assertEqual(json.loads(out), rep)
        self.assertEqual((rep["verdict"], rep["counts_for_gate"], rep["cancelled"]["exit_status"]),
                         ("FAIL", False, 128 + signal.SIGTERM))

    def test_ssh_round_trip_keeps_lifeline_open_without_spurious_cancel(self) -> None:
        proc = self.launch("return")
        try:
            out, err = proc.communicate(timeout=120)
        finally:
            if proc.poll() is None:
                os.killpg(proc.pid, signal.SIGKILL)
                proc.wait()
        rep = json.loads(out)
        self.assertEqual(rep["mode"], "ssh", err[-3000:])
        self.assertEqual((proc.returncode, rep["verdict"]), (1, "FAIL"))  # the fake gate never started a run
        self.assertEqual(json.loads((self.marks / "remote-teardown-begin").read_text()), [], "no spurious lifeline cancel")
        self.assertEqual(list(self.remote_tmp.iterdir()), [])
        self.assertEqual(json.loads(self.out.read_text()), rep)

    def test_remote_script_frames_the_stage_and_forwards_the_lifeline(self) -> None:
        script = sq.remote_script(sq.parse_args(["--ssh-host", "node", "--bin-dir", "bin"]))
        self.assertIn('IFS= read -r n || exit 3', script)
        self.assertIn('head -c "$n" | tar -xf - -C "$d"', script)
        self.assertTrue(script.rstrip().endswith("--stdin-lifeline"), script)
        with self.assertRaises(sq.GateError):
            sq.validate_args(sq.parse_args(["--kubeconfig", __file__, "--stdin-lifeline"]))

    def test_cancel_remote_kills_the_ssh_group_when_the_remote_never_exits(self) -> None:
        proc = subprocess.Popen(["sh", "-c", "trap '' TERM; exec sleep 60"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                start_new_session=True, bufsize=0)
        with mock.patch.object(sq, "KILL_GRACE_S", 0.5):
            rec = sq.cancel_remote(proc, timeout=0.5)
        self.assertTrue(rec["lifeline_closed"])
        self.assertFalse(rec["ssh_exited"])
        self.assertIsNotNone(proc.returncode)
        self.assertFalse(sq._group_alive(proc.pid))


class AstraR6RuntimeDirTests(TmpCase):
    """R6 P1-7: /run/rksq-* gets the work dir's mount-aware, non-silent teardown."""

    def setUp(self) -> None:
        super().setUp()
        self.run_base = self.tmp / "run"
        self.run_base.mkdir(mode=0o755)
        self.mounts = self.tmp / "mounts"
        self.mounts.write_text("proc /proc proc rw 0 0\n")
        args = sq.parse_args(["--node-local", "--bin-dir", str(self.tmp)])
        with mock.patch.object(sq.NodeLocalCluster, "RUNTIME_BASE", self.run_base), \
                mock.patch.object(sq.tempfile, "mkdtemp", side_effect=AssertionError("runtime dir must be created + pinned, not mkdtemp")):
            self.cluster = sq.NodeLocalCluster(args, self.tmp / "work")
        self.addCleanup(self.cluster.rt_pin.close)
        self.rt = self.cluster.rt_dir
        self.cluster.mounts_file = self.mounts
        (self.rt / "netns" / "cni-1").mkdir(parents=True)
        (self.rt / "rt.sock").write_text("")

    def runtime_failures(self, td: dict[str, Any]) -> list[str]:
        return [f for f in sq.judge_node_teardown(td) if "runtime dir" in f]

    def stop(self) -> dict[str, Any]:
        with mock.patch.object(sq.shutil, "rmtree", side_effect=AssertionError("never rmtree(ignore_errors=True)")):
            return self.cluster.stop()

    def test_runtime_dir_is_pinned_under_the_runtime_base(self) -> None:
        self.assertEqual(self.rt.parent, self.run_base)
        self.assertTrue(self.rt.name.startswith(sq.RUNTIME_DIR_PREFIX))
        self.assertEqual(stat.S_IMODE(self.rt.stat().st_mode), 0o700)

    def test_clean_runtime_dir_is_removed_and_verified(self) -> None:
        td = self.stop()
        self.assertTrue(td["runtime_dir_teardown"]["removed"], td)
        self.assertFalse(self.rt.exists())
        self.assertEqual(self.runtime_failures(td), [])

    def test_astra_leaked_mount_under_runtime_dir_fails_and_preserves(self) -> None:
        self.mounts.write_text(f"nsfs {self.rt}/netns/cni-1 nsfs rw 0 0\n")
        self.cluster.umount = lambda *a, **k: {"ok": False, "error": "EBUSY"}
        td = self.stop()
        rt = td["runtime_dir_teardown"]
        self.assertFalse(rt["removed"])
        self.assertIn("refusing to remove", rt["error"])
        self.assertTrue((self.rt / "rt.sock").exists(), "never rmtree through a live mount")
        self.assertTrue(self.runtime_failures(td), td)
        rep = sq.finalize_host_report({"verdict": "PASS", "counts_for_gate": True, "failures": []}, td, {"removed": True, "unmount": {"ok": True}})
        self.assertEqual((rep["verdict"], rep["counts_for_gate"]), ("FAIL", False))

    def test_mount_surviving_a_successful_umount_under_runtime_dir_fails(self) -> None:
        self.mounts.write_text(f"nsfs {self.rt}/netns/cni-1 nsfs rw 0 0\n")
        self.cluster.umount = lambda *a, **k: {"ok": True, "error": ""}
        td = self.stop()
        self.assertEqual(len(td["runtime_dir_teardown"]["unmount"]["remaining"]), 1)
        self.assertTrue(self.runtime_failures(td))

    def test_astra_removal_failure_under_runtime_dir_fails(self) -> None:
        def broken(work: pathlib.Path, pin: Any, errors: list[str]) -> None:
            errors.append(f"{work}/netns: [Errno 16] Device or resource busy")
        with mock.patch.object(sq, "remove_pinned_tree", broken):
            td = self.stop()
        rt = td["runtime_dir_teardown"]
        self.assertFalse(rt["removed"])
        self.assertIn("removal of", rt["error"])
        self.assertTrue(any("Device or resource busy" in f for f in self.runtime_failures(td)), td)
        with mock.patch.object(sq, "remove_pinned_tree", side_effect=OSError(13, "Permission denied")):
            cluster2 = sq.NodeLocalCluster.__new__(sq.NodeLocalCluster)
            cluster2.__dict__.update(self.cluster.__dict__)
            with mock.patch.object(sq.NodeLocalCluster, "RUNTIME_BASE", self.run_base):
                cluster2.rt_pin = sq.create_and_pin_work_dir(self.run_base, prefix=sq.RUNTIME_DIR_PREFIX)
            cluster2.rt_dir = cluster2.rt_pin.path
            cluster2.teardown = {}
            td2 = cluster2.stop()
        self.assertIn("Permission denied", td2["runtime_dir_teardown"]["error"])
        self.assertTrue(self.runtime_failures(td2))

    def test_unreadable_mount_table_fails(self) -> None:
        self.cluster.mounts_file = self.tmp / "no-such-mounts"
        td = self.stop()
        self.assertFalse(td["runtime_dir_teardown"]["removed"])
        self.assertTrue(self.rt.exists())
        self.assertTrue(self.runtime_failures(td))


class AstraR6ReportPublishTests(TmpCase):
    """R6 P1-8: report publication never follows a planted symlink."""

    def test_astra_preplanted_tmp_symlink_target_is_untouched(self) -> None:
        out = self.tmp / "report.json"
        victim = self.tmp / "victim.txt"
        victim.write_text("precious\n")
        planted = self.tmp / "report.json.tmp"
        planted.symlink_to(victim)
        with contextlib.redirect_stdout(io.StringIO()):
            sq.emit({"gate": sq.GATE, "verdict": "FAIL"}, str(out))
        self.assertEqual(victim.read_text(), "precious\n", "symlink target must stay untouched")
        self.assertTrue(planted.is_symlink() and os.readlink(planted) == str(victim))
        self.assertEqual(json.loads(out.read_text())["verdict"], "FAIL")
        self.assertFalse(out.is_symlink())
        self.assertEqual(sorted(p.name for p in self.tmp.iterdir()), ["report.json", "report.json.tmp", "victim.txt"],
                         "no temp file left behind")

    def test_report_out_symlink_is_replaced_not_followed(self) -> None:
        out = self.tmp / "report.json"
        victim = self.tmp / "victim.txt"
        victim.write_text("precious\n")
        out.symlink_to(victim)
        sq.publish_report(out, "{}\n")
        self.assertEqual(victim.read_text(), "precious\n")
        self.assertFalse(out.is_symlink())
        self.assertEqual(out.read_text(), "{}\n")

    def test_temp_file_is_exclusive_and_cleaned_up_on_error(self) -> None:
        out = self.tmp / "report.json"
        opened: list[tuple[str, int]] = []
        real_open = os.open

        def spy(path: Any, flags: int, *a: Any, **k: Any) -> int:
            opened.append((str(path), flags))
            return real_open(path, flags, *a, **k)

        with mock.patch.object(sq.os, "open", spy), mock.patch.object(sq.os, "replace", side_effect=OSError("EXDEV")):
            with self.assertRaises(OSError):
                sq.publish_report(out, "{}\n")
        tmp_path, flags = opened[0]
        for flag in (os.O_CREAT, os.O_EXCL, os.O_NOFOLLOW):
            self.assertTrue(flags & flag, f"temp file must be opened with {flag:#o}")
        self.assertRegex(pathlib.Path(tmp_path).name, r"^\.report\.json\.[0-9a-f]{16}\.tmp$")
        self.assertEqual(list(self.tmp.iterdir()), [], "temp file removed on error, nothing published")

    def test_concurrent_publishers_never_share_a_temp_name(self) -> None:
        out = self.tmp / "report.json"
        names: set[str] = set()
        real_replace = os.replace

        def spy(src: Any, dst: Any, **kw: Any) -> None:
            names.add(str(src))
            real_replace(src, dst, **kw)

        with mock.patch.object(sq.os, "replace", spy):
            for i in range(20):
                sq.publish_report(out, f'{{"n": {i}}}\n')
        self.assertEqual(len(names), 20)
        self.assertEqual(json.loads(out.read_text()), {"n": 19})


# ---------------------------------------------------------------------------
# Astra R7 P1 blockers
# ---------------------------------------------------------------------------


@contextlib.contextmanager
def recording_signal_guard() -> Any:
    """Replace the test process's SIGTERM/SIGHUP/SIGINT dispositions with a
    recording handler, so a regression that restores handlers too early can
    never kill the test runner (it fails an assertion instead)."""
    seen: list[int] = []
    prev = {s: signal.getsignal(s) for s in sq.Cancellation.SIGNALS}
    for s in prev:
        signal.signal(s, lambda n, _f: seen.append(n))
    try:
        yield seen
    finally:
        for s, h in prev.items():
            signal.signal(s, h)


def pass_report() -> dict[str, Any]:
    return {"gate": sq.GATE, "mode": "kubeconfig", "verdict": "PASS", "counts_for_gate": True, "failures": []}


class AstraR7RbacClaimCancellationTests(TmpCase):
    """R7 P1-1: an RBAC create + its UID record is one cancellation critical
    section, and a create intent recorded BEFORE each POST lets teardown
    reconcile a POST whose outcome never reached us."""

    def state(self, fc: FakeCluster) -> dict[str, Any]:
        return json.loads(fc.state_path.read_text())

    def test_astra_sigterm_after_rbac_create_committed_still_records_uid_and_revokes(self) -> None:
        for kind in ("ClusterRole", "ClusterRoleBinding"):
            with self.subTest(kind=kind):
                fc = FakeCluster(pathlib.Path(tempfile.mkdtemp(dir=self.tmp)), signal_parent_on=[f"rbac_create:{kind}"])
                with cancellation_installed():
                    with self.assertRaises(SystemExit) as cm:
                        fc.run(teardown_timeout_s=0.5)
                self.assertEqual(cm.exception.code, 128 + signal.SIGTERM)
                self.assertEqual([a[0] for a in fc.calls("signal")], [f"rbac_create:{kind}"])
                self.assertNotIn("run", fc.sonobuoy_cmds(), "cancelled before `sonobuoy run`")
                after = self.state(fc)
                self.assertEqual((after["ns"], after["rbac"]), (False, []),
                                 "the committed create's UID was recorded, so teardown revoked it (never orphaned)")
                name = sq.run_rbac_name(json.loads((fc.tmp / "work" / "sonobuoy-namespace.json").read_text())
                                        ["metadata"]["labels"][sq.RUN_ID_KEY])
                self.assertIn(f"/apis/rbac.authorization.k8s.io/v1/clusterroles/{name}", fc.raw_deletes())

    def test_astra_interrupted_post_is_reconciled_from_its_create_intent(self) -> None:
        for kind in ("ClusterRole", "ClusterRoleBinding"):
            with self.subTest(kind=kind):
                fc = FakeCluster(pathlib.Path(tempfile.mkdtemp(dir=self.tmp)), create_rbac_commit_then_fail=kind)
                rep = fc.run(teardown_timeout_s=0.5)
                owner = rep["namespace_owner"]
                name = sq.run_rbac_name(owner["run_id"])
                self.assertNotIn("run", fc.sonobuoy_cmds())
                self.assertTrue(any("outcome unknown" in f for f in rep["failures"]), rep["failures"])
                adopted = [r for r in owner["rbac"] if r.get("adopted") == "sent-create-intent"]
                self.assertEqual([(r["kind"], r["name"]) for r in adopted], [(kind, name)])
                self.assertEqual(owner["rbac_intents"], [], "the intent was resolved")
                self.assertEqual(self.state(fc)["rbac"], [], "the object the interrupted POST created was revoked by its UID")
                plural = "clusterroles" if kind == "ClusterRole" else "clusterrolebindings"
                self.assertIn(f"/apis/rbac.authorization.k8s.io/v1/{plural}/{name}", fc.raw_deletes())
                td = rep["teardown"]
                self.assertTrue(td["delete_ok"] and td["verified"], td)
                self.assertEqual((rep["verdict"], rep["counts_for_gate"]), ("FAIL", False))

    def test_create_intent_is_recorded_before_the_post(self) -> None:
        owner: dict[str, Any] = {"run_id": "a" * 24, "uid": "u", "created": 0.0, "rbac": []}
        seen: list[Any] = []

        class Tools:
            def kubectl_run(self, *args: str, timeout: float = 60.0) -> dict[str, Any]:
                seen.append(json.loads(json.dumps(owner.get("rbac_intents"))))
                return {"argv": ["kubectl", *args], "rc": 1, "stdout": "", "stderr": "i/o timeout", "timed_out": False}

        with self.assertRaises(sq.GateError):
            sq.claim_sonobuoy_rbac(Tools(), self.tmp, owner)  # type: ignore[arg-type]
        intent = {"kind": "ClusterRole", "name": sq.run_rbac_name("a" * 24), "state": "sent"}
        self.assertEqual(seen, [[intent]], "the intent exists while the POST is in flight")
        self.assertEqual(owner["rbac_intents"], [intent])
        self.assertEqual(sq.rbac_claim_names(owner), [{"kind": "ClusterRole", "name": intent["name"]}])

    def test_unprovable_intent_object_is_never_adopted_or_deleted(self) -> None:
        run_id = "b" * 24
        name = sq.run_rbac_name(run_id)
        good = sq.cluster_role_manifest(run_id)
        good["metadata"].update(uid="uid-x", creationTimestamp="2026-12-05T00:00:05Z")
        for label, mutate in (
            ("no run-id annotation", lambda d: d["metadata"]["annotations"].clear()),
            ("foreign rules", lambda d: d.update(rules=[{"apiGroups": [""], "resources": ["pods"], "verbs": ["get"]}])),
            ("predates claim", lambda d: d["metadata"].update(creationTimestamp="2026-12-04T00:00:00Z")),
        ):
            with self.subTest(label):
                doc = json.loads(json.dumps(good))
                mutate(doc)
                owner = {"run_id": run_id, "created": float(sq.creation_time({"metadata": {"creationTimestamp": "2026-12-05T00:00:00Z"}})),
                         "rbac": [], "rbac_intents": [{"kind": "ClusterRole", "name": name, "state": "sent"}]}
                with mock.patch.object(sq, "read_rbac_doc", return_value=(doc, "")):
                    problems = sq.adopt_sent_rbac_intents(None, owner)  # type: ignore[arg-type]
                self.assertTrue(problems)
                self.assertEqual(owner["rbac"], [])
                self.assertEqual(len(owner["rbac_intents"]), 1)
        owner = {"run_id": run_id, "created": 0.0, "rbac": [], "rbac_intents": [{"kind": "ClusterRole", "name": name, "state": "unconfirmed"}]}
        with mock.patch.object(sq, "read_rbac_doc", side_effect=AssertionError("unconfirmed intents are never adopted")):
            self.assertTrue(sq.adopt_sent_rbac_intents(None, owner))  # type: ignore[arg-type]
        self.assertEqual(owner["rbac"], [])


class AstraR7RevokeRbacFirstTests(TmpCase):
    """R7 P1-2: the cluster-admin grant is revoked BEFORE the namespace, and a
    failed label-selected LIST still revokes every recorded claim by name."""

    def state(self, fc: FakeCluster) -> dict[str, Any]:
        return json.loads(fc.state_path.read_text())

    def test_astra_transient_rbac_list_failure_still_revokes_the_grant(self) -> None:
        for name, override in (("owned namespace", {}), ("namespace gone", {"drop_ns": True})):
            with self.subTest(name):
                fc = FakeCluster(pathlib.Path(tempfile.mkdtemp(dir=self.tmp)), rbac_list_json_rc=1, **override)
                rep = fc.run(teardown_timeout_s=0.5)
                rbac_name = sq.run_rbac_name(rep["namespace_owner"]["run_id"])
                paths = [f"/apis/rbac.authorization.k8s.io/v1/clusterrolebindings/{rbac_name}",
                         f"/apis/rbac.authorization.k8s.io/v1/clusterroles/{rbac_name}"]
                want = paths if override else [*paths, "/api/v1/namespaces/sonobuoy"]
                self.assertEqual(fc.raw_deletes(), want, "binding, then role, then (only if ours) the namespace")
                self.assertEqual(self.state(fc)["rbac"], [], "the cluster-admin grant must not stay live")
                td = rep["teardown"]
                refused = td.get("rbac_refused") or (td.get("rbac_revocation") or {}).get("rbac_refused")
                self.assertTrue(any("cannot list run RBAC by label" in r for r in refused), td)
                self.assertEqual((rep["verdict"], rep["counts_for_gate"]), ("FAIL", False), "a failed LIST is still a FAIL")

    def test_rbac_is_gone_before_the_namespace_delete_is_issued(self) -> None:
        fc = make_two_node(FakeCluster(self.tmp))
        rep = fc.run()
        raw = fc.raw_deletes()
        self.assertEqual(raw[-1], "/api/v1/namespaces/sonobuoy")
        self.assertEqual(len(raw), 3)
        self.assertTrue(all("/apis/rbac.authorization.k8s.io/" in p for p in raw[:2]))
        self.assertEqual((rep["verdict"], rep["counts_for_gate"]), ("PASS", True))


def nested_junit(inner_props: dict[str, str], outer_props: dict[str, str] | None = None) -> bytes:
    """A passing quick-mode report whose testcases live in a `<testsuite>`
    NESTED inside another one (Ginkgo never emits this)."""
    def block(props: dict[str, str]) -> str:
        return "<properties>" + "".join(f'<property name="{k}" value="{v}"></property>' for k, v in props.items()) + "</properties>"
    flat = junit_xml(PASSING_CASES).decode()
    rows = flat[flat.index("    <testcase"):flat.rindex("</testcase>") + len("</testcase>")]
    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n<testsuites tests="4" failures="0" errors="0">\n'
        f'  <testsuite name="outer" tests="0" failures="0" errors="0" skipped="0">{block(outer_props or GINKGO_OK)}\n'
        f'    <testsuite name="inner" tests="4" failures="0" errors="0" skipped="0">{block(inner_props)}\n{rows}\n'
        "    </testsuite>\n  </testsuite>\n</testsuites>\n"
    ).encode()


class AstraR7NestedJunitSuiteTests(TmpCase):
    """R7 P1-3: every `<testsuite>` (any depth) is judged before its cases count; blank booleans fail closed."""

    def judge(self, data: bytes) -> list[str]:
        return sq.judge_junit(sq.summarize_junit([sq.parse_junit(data, "junit_01.xml")]))

    def test_astra_nested_dry_run_or_failed_suite_never_contributes_passing_cases(self) -> None:
        for marker, needle in (({"DryRun": "true"}, "dry run"), ({"SuiteSucceeded": "false"}, "suite failed")):
            with self.subTest(marker=marker):
                got = self.judge(nested_junit({**GINKGO_OK, **marker}))
                self.assertTrue(any("'inner'" in f and needle in f for f in got), got)
                self.assertTrue(any("nested inside" in f for f in got), got)

    def test_nested_suite_is_refused_even_with_clean_markers(self) -> None:
        got = self.judge(nested_junit(GINKGO_OK))
        self.assertTrue(any("nested inside <testsuite 'outer'>" in f for f in got), got)
        summary = sq.summarize_junit([sq.parse_junit(nested_junit(GINKGO_OK), "j")])
        # Astra R8 P1-10: a nested (refused) suite is never validated, so its
        # testcases are never counted and are themselves refused.
        self.assertEqual(summary["total"], 0, "testcases of a nested suite are never counted")
        self.assertTrue(any("4 <testcase> element(s) under <testsuite 'inner'>" in f for f in got), got)

    def test_astra_blank_boolean_markers_fail_closed(self) -> None:
        for name in ("DryRun", "SuiteSucceeded"):
            for value in ("", "   "):
                with self.subTest(name=name, value=value):
                    got = self.judge(ginkgo_junit(PASSING_CASES, {**GINKGO_OK, name: value}))
                    self.assertTrue(any(name in f and "not a boolean" in f for f in got), got)
        self.assertEqual(self.judge(ginkgo_junit(PASSING_CASES, GINKGO_OK)), [], "a real flat Ginkgo report still passes")

    def test_e2e_flow_nested_dry_run_is_a_fail(self) -> None:
        fc = make_two_node(FakeCluster(self.tmp, junit=nested_junit({**GINKGO_OK, "DryRun": "true"})))
        rep = fc.run()
        self.assertEqual((rep["verdict"], rep["counts_for_gate"]), ("FAIL", False))
        self.assertTrue(any("JUnit suite marker" in f and "DryRun" in f for f in rep["failures"]), rep["failures"])


class AstraR7SshNeverCountsTests(TmpCase):
    """R7 P1-4: the SSH wrapper never trusts the remote `counts_for_gate`."""

    def full_evidence(self, nodes: list[str]) -> dict[str, Any]:
        return {**pass_report(), "mode": "node-local",
                "server": {"identity": "rustkube"},
                "cluster": {"nodes": [{"name": n, "ready": True} for n in nodes]},
                "status": {"plugins": [{"plugin": "systemd-logs", "node": n, "status": "complete", "result_status": "passed",
                                        "result_counts": {"passed": 1}} for n in nodes]}}

    def test_astra_remote_counting_pass_without_evidence_never_counts(self) -> None:
        rep, _ = run_remote_with(pass_report(), 0)
        self.assertEqual((rep["verdict"], rep["counts_for_gate"]), ("PASS", False))
        self.assertIn(sq.SSH_SINGLE_NODE_EXCLUSION, rep["gate_exclusions"])
        self.assertTrue(any("not 'rustkube'" in e for e in rep["gate_exclusions"]), "evidence re-judged locally")
        self.assertTrue(any("single-node smoke run: 0" in e for e in rep["gate_exclusions"]), rep["gate_exclusions"])

    def test_even_full_remote_two_node_evidence_never_counts_over_ssh(self) -> None:
        rep, _ = run_remote_with(self.full_evidence(["n1", "n2"]), 0)
        self.assertEqual((rep["verdict"], rep["counts_for_gate"]), ("PASS", False))
        self.assertEqual(rep["gate_exclusions"], [sq.SSH_SINGLE_NODE_EXCLUSION])
        rep1, _ = run_remote_with({**self.full_evidence(["n1"]), "gate_exclusions": "garbage"}, 0)
        self.assertIs(rep1["counts_for_gate"], False)
        self.assertIn(sq.SSH_SINGLE_NODE_EXCLUSION, rep1["gate_exclusions"])


class AstraR7KillGroupPgidReuseTests(TmpCase):
    """R7 P1-5: the leader stays UNREAPED across every group signal (its PGID cannot be reused)."""

    def spy_killpg(self, calls: list[tuple[int, bool]]) -> Any:
        real = os.killpg

        def spy(pgid: int, sig: int) -> None:
            if sig:
                try:
                    os.waitid(os.P_PID, pgid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
                    reaped = False
                except ChildProcessError:
                    reaped = True
                calls.append((sig, reaped))
            real(pgid, sig)
        return spy

    def test_astra_leader_unreaped_through_sigterm_and_sigkill_passes(self) -> None:
        proc, member = self.timeout_group()
        calls: list[tuple[int, bool]] = []
        with mock.patch.object(sq.os, "killpg", self.spy_killpg(calls)):
            sq._kill_group(proc, grace=0.5)
        self.assertEqual([c[0] for c in calls], [signal.SIGTERM, signal.SIGKILL])
        self.assertEqual([c[1] for c in calls], [False, False], "never signal a PGID whose leader we already reaped")
        self.assertEqual(proc.returncode, -signal.SIGTERM, "reaped once after the last group signal")
        self.assertEqual(member.wait(timeout=2), -signal.SIGKILL)
        self.assertFalse(sq._group_alive(proc.pid))

    def test_astra_post_drain_group_signal_still_has_an_unreaped_leader(self) -> None:
        pidfile = self.tmp / "grandchild.pid"
        prog = ("import os, sys, time\n"
                "if os.fork() == 0:\n"
                "    os.setsid()\n"
                "    open(sys.argv[1], 'w').write(str(os.getpid()))\n"
                "    time.sleep(60); os._exit(0)\n"
                "print('leader', flush=True)\n"
                "time.sleep(60)\n")
        calls: list[tuple[int, bool]] = []
        try:
            with mock.patch.object(sq, "KILL_GRACE_S", 0.5), mock.patch.object(sq, "DRAIN_TIMEOUT_S", 1.0), \
                    mock.patch.object(sq.os, "killpg", self.spy_killpg(calls)):
                res = sq.run_cmd([sys.executable, "-c", prog, str(pidfile)], dict(os.environ), timeout=1.0)
            self.assertTrue(res["timed_out"] and res.get("drain_timed_out"), res)
            self.assertGreaterEqual(len(calls), 2, "the timeout pass AND the post-drain pass signal the group")
            self.assertTrue(all(not reaped for _, reaped in calls), calls)
            self.assertIsNotNone(res["rc"], "the leader is reaped once at the end")
        finally:
            for _ in range(50):
                if pidfile.exists() and pidfile.read_text():
                    with contextlib.suppress(ProcessLookupError):
                        os.kill(int(pidfile.read_text()), signal.SIGKILL)
                    break
                time.sleep(0.1)

    def test_reaped_leader_group_is_never_killpg_signalled(self) -> None:
        proc = subprocess.Popen(["true"], start_new_session=True)
        proc.wait()
        with mock.patch.object(sq.os, "killpg", side_effect=AssertionError("killpg on an unpinned PGID")):
            sq._kill_group(proc, grace=0.2)

    def test_proc_stat_parser_handles_hostile_comm(self) -> None:
        self.assertEqual(sq._proc_stat_pgrp(b"42 (a) b (c) S 1 777 777 0"), ("S", 777))
        self.assertIsNone(sq._proc_stat_pgrp(b"garbage"))


class AstraR7SpawnCancellationTests(TmpCase):
    """R7 P1-6: a signal during process creation can never orphan the child."""

    def test_astra_signal_during_command_spawn_kills_the_new_group(self) -> None:
        spawned: list[subprocess.Popen[Any]] = []
        real_popen = subprocess.Popen

        def popen(argv: list[str], **kw: Any) -> subprocess.Popen[Any]:
            proc = real_popen(argv, **kw)
            spawned.append(proc)
            self.addCleanup(lambda: proc.poll() is None and os.killpg(proc.pid, signal.SIGKILL))
            os.kill(os.getpid(), signal.SIGTERM)  # lands before Popen returns to run_cmd
            return proc

        with cancellation_installed(), mock.patch.object(sq.subprocess, "Popen", popen), mock.patch.object(sq, "KILL_GRACE_S", 1.0):
            with self.assertRaises(SystemExit) as cm:
                sq.run_cmd(["sleep", "60"], dict(os.environ), timeout=30)
        self.assertEqual(cm.exception.code, 128 + signal.SIGTERM)
        self.assertIsNotNone(spawned[0].returncode, "the spawned command was killed and reaped, not orphaned")
        self.assertFalse(sq._group_alive(spawned[0].pid))

    def test_astra_signal_during_server_spawn_registers_it_for_stop(self) -> None:
        run_base, bins, work = self.tmp / "run", self.tmp / "bins", self.tmp / "work"
        run_base.mkdir(mode=0o755)
        bins.mkdir()
        work.mkdir()
        for b in sq.REQUIRED_BINS:
            (bins / b).write_bytes(b"")
        with mock.patch.object(sq.NodeLocalCluster, "RUNTIME_BASE", run_base):
            cluster = sq.NodeLocalCluster(sq.parse_args(["--node-local", "--bin-dir", str(bins)]), work)
        self.addCleanup(cluster.rt_pin.close)
        cluster.cg_parent = self.tmp / "cg"
        cluster.ip_fwd = self.tmp / "ip_forward"
        cluster.ip_fwd.write_text("1\n")
        cluster.route_localnet = self.tmp / "route_localnet"
        cluster.route_localnet.write_text("1\n")
        cluster.mounts_file = self.tmp / "mounts"
        cluster.mounts_file.write_text("proc /proc proc rw 0 0\n")
        fake_cd = types.SimpleNamespace(
            nft_table_exists=lambda: False,
            ensure_cni_plugins=lambda *a, **k: self.tmp,
            write_cni_config=lambda *a, **k: (self.tmp, None),
            pick_free_port=lambda: 1, detect_host_ipv4=lambda: "127.0.0.1",
            record_nft_teardown=lambda td: td.update(nft_table_removed_by_server=True))
        spawned: list[subprocess.Popen[Any]] = []
        real_popen = subprocess.Popen

        def popen(_argv: list[str], **kw: Any) -> subprocess.Popen[Any]:
            proc = real_popen(["sleep", "60"], **kw)
            spawned.append(proc)
            self.addCleanup(lambda: proc.poll() is None and os.killpg(proc.pid, signal.SIGKILL))
            os.kill(os.getpid(), signal.SIGTERM)
            return proc

        with cancellation_installed(), mock.patch.object(sq, "load_coredns_gate", lambda: fake_cd), \
                mock.patch.object(sq.subprocess, "Popen", popen):
            with self.assertRaises(SystemExit) as cm:
                cluster.start()
            self.assertEqual(cm.exception.code, 128 + signal.SIGTERM)
            self.assertIs(cluster.proc, spawned[0], "the server was registered before the deferred cancellation was delivered")
            td = cluster.stop()
        self.assertEqual(td["server_exit"], "sigterm")
        self.assertIsNotNone(spawned[0].returncode)
        self.assertTrue(td["runtime_dir_teardown"]["removed"], td)

    def test_node_local_cni_profiles_conformance_and_minimal(self) -> None:
        """Default conformance profile enables ipMasq + portmap + route_localnet (and restores it);
        minimal profile keeps ipMasq=False, portmap=False, and never touches route_localnet."""
        bins = self.tmp / "bins"
        bins.mkdir()
        for b in sq.REQUIRED_BINS:
            (bins / b).write_bytes(b"")
        for profile, want_conformance in (("conformance", True), ("minimal", False)):
            run_base = self.tmp / f"run-{profile}"
            run_base.mkdir()
            work = self.tmp / f"work-{profile}"
            work.mkdir()
            argv = ["--node-local", "--bin-dir", str(bins)]
            if profile != "conformance":
                argv += ["--cni-profile", profile]
            args = sq.parse_args(argv)
            with mock.patch.object(sq.NodeLocalCluster, "RUNTIME_BASE", run_base):
                cluster = sq.NodeLocalCluster(args, work)
            self.addCleanup(cluster.rt_pin.close)
            cluster.cg_parent = self.tmp / f"cg-{profile}"
            cluster.ip_fwd = self.tmp / f"ip_fwd-{profile}"
            cluster.ip_fwd.write_text("0\n")
            cluster.route_localnet = self.tmp / f"rl-{profile}"
            cluster.route_localnet.write_text("0\n")
            cluster.mounts_file = self.tmp / f"mounts-{profile}"
            cluster.mounts_file.write_text("proc /proc proc rw 0 0\n")
            seen: dict[str, Any] = {}

            def fake_ensure(*_a: Any, **kw: Any) -> pathlib.Path:
                seen["ensure"] = kw
                return self.tmp

            def fake_write(*_a: Any, **kw: Any) -> tuple[pathlib.Path, None]:
                seen["write"] = kw
                return (self.tmp, None)

            fake_cd = types.SimpleNamespace(
                nft_table_exists=lambda: False,
                ensure_cni_plugins=fake_ensure,
                write_cni_config=fake_write,
                pick_free_port=lambda: 1,
                detect_host_ipv4=lambda: "127.0.0.1",
                record_nft_teardown=lambda td: td.update(nft_table_removed_by_server=True),
            )
            with mock.patch.object(sq, "load_coredns_gate", lambda: fake_cd), \
                    mock.patch.object(sq.subprocess, "Popen", side_effect=RuntimeError("stop-before-spawn")):
                with self.assertRaisesRegex(RuntimeError, "stop-before-spawn"):
                    cluster.start()
            self.assertEqual(seen["ensure"], {"require_portmap": want_conformance})
            self.assertEqual(seen["write"]["ip_masq"], want_conformance)
            self.assertEqual(seen["write"]["portmap"], want_conformance)
            self.assertEqual(cluster.ip_fwd.read_text().strip(), "1")
            self.assertEqual(cluster.route_localnet.read_text().strip(), "1" if want_conformance else "0")
            td = cluster.stop()
            self.assertEqual(cluster.ip_fwd.read_text().strip(), "0")
            self.assertEqual(cluster.route_localnet.read_text().strip(), "0")
            if want_conformance:
                self.assertEqual(td.get("route_localnet_restored"), "0")
            else:
                self.assertNotIn("route_localnet_restored", td)
        # remote_node_argv forwards non-default --cni-profile and judge_node_teardown checks route_localnet_error
        a_min = sq.parse_args(["--ssh-host", "h", "--bin-dir", str(bins), "--cni-profile", "minimal"])
        self.assertIn("--cni-profile minimal", sq.remote_node_argv(a_min))
        self.assertTrue(
            any("route_localnet_error" in f for f in sq.judge_node_teardown({
                "server_exit": "sigterm", "server_rc": 0, "nft_table_removed_by_server": True,
                "route_localnet_error": "EPERM",
                "runtime_dir_teardown": {"unmount": {"ok": True}, "removed": True},
            }))
        )


class _StalledSshProc:
    """ssh stand-in whose stdin is a real pipe nobody reads (a stalled upload)."""

    def __init__(self, write_fd: int) -> None:
        self.stdin = os.fdopen(write_fd, "wb", buffering=0)
        self.stdout = io.BytesIO(b"")
        self.returncode: int | None = None
        self.pid = 2 ** 22 + 4242

    def poll(self) -> int | None:
        return self.returncode

    def wait(self, timeout: float | None = None) -> int:
        self.returncode = 0
        return 0


class AstraR7SshUploadCancellationTests(TmpCase):
    """R7 P1-7: cancelling a stalled upload never flushes tarfile's buffer into the stalled pipe."""

    def big_file(self) -> pathlib.Path:
        big = self.tmp / "big.bin"
        big.write_bytes(os.urandom(1 << 16) * 64)  # 4 MiB >> pipe capacity
        return big

    def interrupt_main_thread_after(self, delay: float) -> threading.Timer:
        main = threading.get_ident()
        timer = threading.Timer(delay, lambda: signal.pthread_kill(main, signal.SIGTERM))
        timer.start()
        self.addCleanup(timer.cancel)
        return timer

    def watchdog_close(self, fd: int, delay: float = 20.0) -> threading.Timer:
        """Never hang the suite: the pre-fix code blocks in tar's close-time flush."""
        timer = threading.Timer(delay, _close_quiet, (fd,))
        timer.start()
        self.addCleanup(timer.cancel)
        return timer

    def test_astra_cancel_during_blocked_write_aborts_without_flushing(self) -> None:
        files = [(self.big_file(), "bin/big", 0o600)]
        r, w = os.pipe()
        self.addCleanup(_close_quiet, w)
        self.addCleanup(_close_quiet, r)
        pipe = sq._ExactPipeWriter(w, 1 << 30)
        self.watchdog_close(r)
        with cancellation_installed():
            self.interrupt_main_thread_after(0.5)
            started = time.monotonic()
            with self.assertRaises(SystemExit) as cm:
                sq.write_stage_tar(pipe, files)
            elapsed = time.monotonic() - started
        self.assertEqual(cm.exception.code, 128 + signal.SIGTERM)
        self.assertLess(elapsed, 5.0, "unwinding never blocked on a userland flush into the stalled pipe")
        self.assertTrue(pipe.aborted)
        written = pipe.n
        pipe.write(b"x" * 10240)
        self.assertEqual(pipe.n, written, "an aborted writer never touches the descriptor again")

    def test_astra_run_remote_starts_remote_teardown_immediately(self) -> None:
        big = self.big_file()
        r, w = os.pipe()
        self.addCleanup(_close_quiet, r)
        self.watchdog_close(r)
        cancelled_at: list[float] = []

        def cancel_remote(proc: Any, timeout: float) -> dict[str, Any]:
            cancelled_at.append(time.monotonic())
            sq.close_lifeline(proc)
            return {"lifeline_closed": True}

        args = sq.parse_args(["--ssh-host", "node", "--bin-dir", str(self.tmp)])
        with mock.patch.object(sq, "stage_files", lambda _b: [(big, "bin/big", 0o600)]), \
                mock.patch.object(sq.subprocess, "Popen", lambda *a, **k: _StalledSshProc(w)), \
                mock.patch.object(sq, "cancel_remote", cancel_remote), recording_signal_guard():
            self.interrupt_main_thread_after(0.5)
            started = time.monotonic()
            with self.assertRaises(SystemExit) as cm:
                sq.run_remote(args)
        self.assertEqual(cm.exception.code, 128 + signal.SIGTERM)
        self.assertEqual(len(cancelled_at), 1)
        self.assertLess(cancelled_at[0] - started, 5.0, "cancel_remote (and its bounded timeout) started at once")


def _close_quiet(fd: int) -> None:
    with contextlib.suppress(OSError):
        os.close(fd)


class AstraR7PinnedRmdirTests(TmpCase):
    """R7 P1-8: `removed` needs the PINNED inode unlinked, not just an absent name."""

    def test_astra_rmdir_of_a_swapped_in_replacement_is_not_reported_removed(self) -> None:
        base = self.tmp / "wb"
        base.mkdir(mode=0o700)
        pin = sq.create_and_pin_work_dir(base, prefix=sq.NODE_RUN_PREFIX)
        self.addCleanup(pin.close)
        work = pin.path
        (work / "f").write_text("x")
        moved = self.tmp / "moved-away"
        mounts = self.tmp / "mounts"
        mounts.write_text("proc /proc proc rw 0 0\n")
        real_rmdir = os.rmdir

        def swapping_rmdir(path: Any, *, dir_fd: int | None = None) -> None:
            if dir_fd == pin.parent_fd and path == pin.basename:
                os.rename(work, moved)  # the pinned dir is moved away...
                os.mkdir(work, 0o700)   # ...and an EMPTY replacement takes its name
            if dir_fd is None:
                real_rmdir(path)
            else:
                real_rmdir(path, dir_fd=dir_fd)

        with mock.patch.object(sq.os, "rmdir", swapping_rmdir):
            td = sq.teardown_work_dir(work, mounts_file=mounts, pin=pin)
        self.assertFalse(os.path.lexists(work), "the replacement was what rmdir removed")
        self.assertTrue(moved.is_dir(), "the pinned directory still exists elsewhere")
        self.assertFalse(td["removed"], td)
        self.assertIn("rmdir removed a different directory", td["error"])
        self.assertTrue(sq.judge_work_teardown(td))
        self.assertFalse(pin.unlinked)

    def test_clean_removal_proves_the_pinned_inode_is_gone(self) -> None:
        base = self.tmp / "wb"
        base.mkdir(mode=0o700)
        pin = sq.create_and_pin_work_dir(base, prefix=sq.NODE_RUN_PREFIX)
        self.addCleanup(pin.close)
        (pin.path / "d").mkdir()
        mounts = self.tmp / "mounts"
        mounts.write_text("proc /proc proc rw 0 0\n")
        td = sq.teardown_work_dir(pin.path, mounts_file=mounts, pin=pin)
        self.assertTrue(td["removed"], td)
        self.assertTrue(pin.unlinked)
        self.assertEqual(os.fstat(pin.dir_fd).st_nlink, 0)


class AstraR7ReleaseRaceTests(unittest.TestCase):
    """R7 P1-9: a signal delivered while handlers are being restored is never dropped."""

    def test_astra_signal_during_handler_restoration_is_reraised(self) -> None:
        for deferring in (True, False):
            with self.subTest(deferring=deferring), recording_signal_guard():
                prev = {s: signal.getsignal(s) for s in sq.Cancellation.SIGNALS}
                c = sq.Cancellation()
                c.install()
                c.deferring = deferring
                real_signal = signal.signal
                fired: list[int] = []

                def restoring(signum: int, handler: Any) -> Any:
                    if not fired:
                        fired.append(signum)
                        c._handle(signal.SIGTERM, None)  # delivered mid-restoration
                    return real_signal(signum, handler)

                with mock.patch.object(sq.signal, "signal", restoring):
                    with self.assertRaises(SystemExit) as cm:
                        c.release()
                self.assertEqual(cm.exception.code, 128 + signal.SIGTERM)
                self.assertEqual({s: signal.getsignal(s) for s in prev}, prev, "every handler restored before re-raising")
                self.assertEqual((c.installed, c.pending), (False, []))

    def test_restore_returns_every_recorded_signal_without_raising(self) -> None:
        with recording_signal_guard():
            c = sq.Cancellation()
            self.assertTrue(c.install())
            self.assertFalse(c.install(), "a second install is a no-op that keeps recorded signals")
            c.deferring = True
            c._handle(signal.SIGHUP, None)
            self.assertEqual(c.restore(), [signal.SIGHUP])


CLI_PROBE = r"""
import os, signal, sys
sys.path.insert(0, sys.argv[1])
import test_sonobuoy_quick as sq
mode, out, kubeconfig = sys.argv[2], sys.argv[3], sys.argv[4]
sq.run_local = lambda args: {"gate": sq.GATE, "mode": "kubeconfig", "verdict": "PASS", "counts_for_gate": True, "failures": []}
if mode == "signal-after-commit":
    real_replace = os.replace
    def replace(src, dst, **kw):
        real_replace(src, dst, **kw)
        os.kill(os.getpid(), signal.SIGTERM)
        os.kill(os.getpid(), signal.SIGINT)
    os.replace = replace
sq.cli(["--kubeconfig", kubeconfig, "--report-out", out])
"""


class AstraR7PublicationTests(TmpCase):
    """R7 P1-10: the published report, stdout and the exit status always agree."""

    def main_with(self, report: dict[str, Any], *patches: Any, stdout: Any = None) -> tuple[int, dict[str, Any], str]:
        out = self.tmp / "report.json"
        buf = stdout if stdout is not None else io.StringIO()
        with contextlib.ExitStack() as stack:
            stack.enter_context(recording_signal_guard())
            stack.enter_context(mock.patch.object(sq, "run_local", lambda _a: json.loads(json.dumps(report))))
            for p in patches:
                stack.enter_context(p)
            stack.enter_context(contextlib.redirect_stdout(buf))
            rc = sq.main(["--kubeconfig", __file__, "--report-out", str(out)])
        return rc, json.loads(out.read_text()), buf.getvalue() if isinstance(buf, io.StringIO) else ""

    def test_astra_sigterm_during_temp_file_write_publishes_one_cancelled_fail(self) -> None:
        real_fsync = os.fsync
        fired: list[int] = []

        def fsync(fd: int) -> None:
            if not fired:
                fired.append(fd)
                os.kill(os.getpid(), signal.SIGTERM)
            real_fsync(fd)

        rc, rep, stdout = self.main_with(pass_report(), mock.patch.object(sq.os, "fsync", fsync))
        self.assertEqual(rc, 128 + signal.SIGTERM)
        self.assertEqual((rep["verdict"], rep["counts_for_gate"], rep["cancelled"]["signal"]), ("FAIL", False, signal.SIGTERM))
        self.assertEqual(json.loads(stdout), rep, "stdout shows the same (cancelled) report")
        self.assertEqual([p.name for p in self.tmp.iterdir()], ["report.json"], "the discarded temp file was removed")

    def test_astra_sigterm_before_publication_is_finalized_as_cancelled(self) -> None:
        def run_local(_a: Any) -> dict[str, Any]:
            os.kill(os.getpid(), signal.SIGTERM)  # arrives during finalization (deferred)
            return pass_report()

        rc, rep, _ = self.main_with(pass_report(), mock.patch.object(sq, "run_local", run_local))
        self.assertEqual((rc, rep["verdict"], rep["counts_for_gate"]), (128 + signal.SIGTERM, "FAIL", False))

    def test_astra_broken_stdout_never_flips_a_committed_pass(self) -> None:
        class Broken(io.StringIO):
            def write(self, _s: str) -> int:
                raise BrokenPipeError(32, "Broken pipe")

        rc, rep, _ = self.main_with(pass_report(), stdout=Broken())
        self.assertEqual((rc, rep["verdict"], rep["counts_for_gate"]), (0, "PASS", True))

    def test_signal_during_a_stalled_stdout_write_aborts_only_the_write(self) -> None:
        class Stalled(io.StringIO):
            def write(self, _s: str) -> int:
                os.kill(os.getpid(), signal.SIGTERM)
                time.sleep(10)  # a reader that never drains the pipe
                return 0

        started = time.monotonic()
        rc, rep, _ = self.main_with(pass_report(), stdout=Stalled())
        self.assertLess(time.monotonic() - started, 5.0)
        self.assertEqual((rc, rep["verdict"]), (0, "PASS"), "a signal after the verdict was fixed is late: ignored")

    def run_cli(self, mode: str, close_stdout: bool = False) -> tuple[int, dict[str, Any], str]:
        out = self.tmp / f"{mode}.json"
        proc = subprocess.Popen([sys.executable, "-B", "-c", CLI_PROBE, str(HERE), mode, str(out), str(HERE / "test_sonobuoy_quick.py")],
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        if close_stdout:
            proc.stdout.close()  # type: ignore[union-attr]
            _, err = proc.communicate(timeout=60)
            text = ""
        else:
            raw, err = proc.communicate(timeout=60)
            text = raw.decode()
        return proc.returncode, json.loads(out.read_text()), text + "\n" + err.decode()[-2000:]

    def test_astra_late_signal_after_commit_keeps_the_exit_status_of_the_committed_pass(self) -> None:
        rc, rep, diag = self.run_cli("signal-after-commit")
        self.assertEqual((rc, rep["verdict"], rep["counts_for_gate"]), (0, "PASS", True), diag)

    def test_astra_cli_broken_stdout_pipe_exits_with_the_committed_verdict(self) -> None:
        rc, rep, diag = self.run_cli("plain", close_stdout=True)
        self.assertEqual((rc, rep["verdict"]), (0, "PASS"), diag)


# ---------------------------------------------------------------------------
# Astra R8 P1 blockers
# ---------------------------------------------------------------------------


class AstraR8PublicationOrderTests(TmpCase):
    """R8 P1-1: `PASS` is never printed before the report file is committed AND
    its directory fsynced; every publication error propagates as a FAIL."""

    def run_main(self, report: dict[str, Any], *patches: Any, report_out: bool = True) -> tuple[int, str, pathlib.Path]:
        out = self.tmp / "report.json"
        buf = io.StringIO()
        argv = ["--kubeconfig", __file__] + (["--report-out", str(out)] if report_out else [])
        with contextlib.ExitStack() as stack:
            stack.enter_context(recording_signal_guard())
            stack.enter_context(mock.patch.object(sq, "run_local", lambda _a: json.loads(json.dumps(report))))
            for p in patches:
                stack.enter_context(p)
            stack.enter_context(contextlib.redirect_stdout(buf))
            rc = sq.main(argv)
        return rc, buf.getvalue(), out

    def test_astra_r8_dir_fsync_eio_after_rename_retracts_with_fail_and_never_prints_pass(self) -> None:
        real_fsync = os.fsync

        def fsync(fd: int) -> None:
            if stat.S_ISDIR(os.fstat(fd).st_mode):
                raise OSError(errno.EIO, "Input/output error")
            real_fsync(fd)

        rc, stdout, out = self.run_main(pass_report(), mock.patch.object(sq.os, "fsync", fsync))
        self.assertEqual(rc, 1, "a non-durable publication is never exit 0")
        shown = json.loads(stdout)
        self.assertEqual((shown["verdict"], shown["counts_for_gate"]), ("FAIL", False))
        self.assertTrue(any("report publication" in f and "Input/output error" in f for f in shown["failures"]), shown)
        published = json.loads(out.read_text())
        self.assertEqual(published["verdict"], "FAIL", "the renamed PASS was retracted through the pinned parent fd")
        self.assertEqual(published, shown, "stdout shows exactly the retracted report")
        self.assertEqual([p.name for p in self.tmp.iterdir()], ["report.json"], "no temp file left behind")

    def test_astra_r8_stdout_is_written_only_after_rename_and_dir_fsync(self) -> None:
        events: list[str] = []
        real_fsync, real_replace = os.fsync, os.replace

        def fsync(fd: int) -> None:
            real_fsync(fd)
            events.append("dir-fsync" if stat.S_ISDIR(os.fstat(fd).st_mode) else "file-fsync")

        def replace(src: Any, dst: Any, **kw: Any) -> None:
            real_replace(src, dst, **kw)
            events.append("rename")

        class Recorder(io.StringIO):
            def write(self, s: str) -> int:
                events.append("stdout")
                return super().write(s)

        out = self.tmp / "report.json"
        buf = Recorder()
        with recording_signal_guard(), mock.patch.object(sq, "run_local", lambda _a: pass_report()), \
                mock.patch.object(sq.os, "fsync", fsync), mock.patch.object(sq.os, "replace", replace), \
                contextlib.redirect_stdout(buf):
            rc = sq.main(["--kubeconfig", __file__, "--report-out", str(out)])
        self.assertEqual(rc, 0)
        self.assertEqual(events[:3], ["file-fsync", "rename", "dir-fsync"], events)
        self.assertEqual(set(events[3:]), {"stdout"}, f"stdout is written strictly after the durable commit: {events}")
        self.assertEqual(json.loads(buf.getvalue())["verdict"], "PASS")

    def test_astra_r8_failed_rename_is_a_fail_on_stdout_and_exit_1(self) -> None:
        rc, stdout, out = self.run_main(pass_report(), mock.patch.object(sq.os, "replace", side_effect=OSError(errno.EXDEV, "cross-device")))
        self.assertEqual(rc, 1)
        self.assertEqual(json.loads(stdout)["verdict"], "FAIL")
        self.assertFalse(out.exists(), "nothing published")
        self.assertEqual(list(self.tmp.iterdir()), [], "temp file removed")

    def test_commit_report_propagates_dir_fsync_error_and_retracts(self) -> None:
        out = self.tmp / "r.json"
        tmp = sq.write_report_temp(out, '{"verdict": "PASS"}\n')
        real_fsync = os.fsync

        def dir_fsync_fails(fd: int) -> None:
            if stat.S_ISDIR(os.fstat(fd).st_mode):
                raise OSError(errno.EIO, "EIO")
            real_fsync(fd)

        with mock.patch.object(sq.os, "fsync", dir_fsync_fails):
            with self.assertRaises(OSError):
                sq.commit_report(tmp, out, retract_text=lambda exc: '{"verdict": "FAIL"}\n')
        self.assertEqual(json.loads(out.read_text()), {"verdict": "FAIL"})
        with mock.patch.object(sq.os, "fsync", side_effect=OSError(errno.EIO, "EIO")), \
                mock.patch.object(sq, "write_report_temp", side_effect=OSError(errno.ENOSPC, "ENOSPC")):
            tmp2 = self.tmp / ".r.json.0000000000000000.tmp"
            tmp2.write_text('{"verdict": "PASS"}\n')
            with self.assertRaises(OSError):
                sq.commit_report(tmp2, out, retract_text=lambda exc: '{"verdict": "FAIL"}\n')
        self.assertFalse(out.exists(), "a report that cannot be retracted with a FAIL is unlinked, never left as PASS")


class AstraR8StdoutOnlyCancellationTests(TmpCase):
    """R8 P1-2: the pre-commit signal check runs for stdout-only publication too."""

    def test_astra_r8_sigterm_inside_json_dumps_without_report_out_is_a_cancelled_fail(self) -> None:
        real_dumps = json.dumps
        fired: list[int] = []

        def dumps(*a: Any, **k: Any) -> str:
            if not fired:
                fired.append(1)
                os.kill(os.getpid(), signal.SIGTERM)  # lands while the final report is being formatted
            return real_dumps(*a, **k)

        buf = io.StringIO()
        with recording_signal_guard() as seen, mock.patch.object(sq, "run_local", lambda _a: pass_report()), \
                mock.patch.object(sq.json, "dumps", dumps), contextlib.redirect_stdout(buf):
            rc = sq.main(["--kubeconfig", __file__])
        self.assertEqual(fired, [1])
        self.assertEqual(seen, [], "the signal was caught by the harness, never by the test runner")
        self.assertEqual(rc, 128 + signal.SIGTERM)
        shown = json.loads(buf.getvalue())
        self.assertEqual((shown["verdict"], shown["counts_for_gate"], shown["cancelled"]["signal"]), ("FAIL", False, signal.SIGTERM))
        self.assertNotIn('"verdict": "PASS"', buf.getvalue())

    def test_pre_commit_check_drains_a_kernel_pending_signal(self) -> None:
        real_block = sq.block_cancel_signals

        def block() -> Any:
            mask = real_block()
            signal.pthread_kill(threading.main_thread().ident, signal.SIGHUP)  # kernel-pending while blocked
            return mask

        buf = io.StringIO()
        with recording_signal_guard() as seen, mock.patch.object(sq, "run_local", lambda _a: pass_report()), \
                mock.patch.object(sq, "block_cancel_signals", block), contextlib.redirect_stdout(buf):
            rc = sq.main(["--kubeconfig", __file__])
        self.assertEqual(seen, [])
        self.assertEqual(rc, 128 + signal.SIGHUP)
        self.assertEqual(json.loads(buf.getvalue())["cancelled"]["signal"], signal.SIGHUP)


class AstraR8RbacNonceTests(TmpCase):
    """R8 P1-3: a lost-response RBAC object is adopted ONLY with this run's secret nonce."""

    def state(self, fc: FakeCluster) -> dict[str, Any]:
        return json.loads(fc.state_path.read_text())

    def test_astra_r8_every_rbac_create_carries_a_secret_nonce_never_published(self) -> None:
        fc = make_two_node(FakeCluster(self.tmp))
        rep = fc.run()
        self.assertEqual(rep["verdict"], "PASS", rep["failures"])
        work = fc.tmp / "work"
        nonces = set()
        for f in ("sonobuoy-clusterrole.json", "sonobuoy-clusterrolebinding.json"):
            labels = json.loads((work / f).read_text())["metadata"]["labels"]
            nonce = labels[sq.RBAC_NONCE_KEY]
            self.assertRegex(nonce, r"^[0-9a-f]{32}$")
            self.assertNotIn(nonce, json.dumps(sq.cluster_role_manifest(rep["namespace_owner"]["run_id"])))
            self.assertNotIn(rep["namespace_owner"]["run_id"], nonce)
            nonces.add(nonce)
        self.assertEqual(len(nonces), 1, "one secret per run")
        self.assertNotIn(nonces.pop(), json.dumps(rep), "the secret nonce never appears in the published report")
        self.assertNotIn("rbac_nonce", rep["namespace_owner"])
        self.assertNotEqual(sq.new_rbac_nonce(), sq.new_rbac_nonce())

    def test_astra_r8_lookalike_without_the_secret_nonce_is_never_adopted(self) -> None:
        run_id, nonce = "c" * 24, "d" * 32
        name = sq.run_rbac_name(run_id)
        since = float(sq.creation_time({"metadata": {"creationTimestamp": "2026-12-05T00:00:00Z"}}))
        for label, nonce_label, adopted in (("no nonce", None, False), ("wrong nonce", "e" * 32, False), ("our nonce", nonce, True)):
            with self.subTest(label):
                doc = sq.cluster_role_manifest(run_id)  # exact body + markers + fresh timestamp
                if nonce_label is not None:
                    doc["metadata"]["labels"][sq.RBAC_NONCE_KEY] = nonce_label
                doc["metadata"].update(uid="uid-replacement", creationTimestamp="2026-12-05T00:00:05Z")
                owner = {"run_id": run_id, "created": since, "rbac_nonce": nonce, "rbac": [],
                         "rbac_intents": [{"kind": "ClusterRole", "name": name, "state": "sent"}]}
                with mock.patch.object(sq, "read_rbac_doc", return_value=(doc, "")):
                    problems = sq.adopt_sent_rbac_intents(None, owner)  # type: ignore[arg-type]
                self.assertEqual(bool(owner["rbac"]), adopted, owner)
                self.assertEqual(bool(problems), not adopted, problems)
                self.assertEqual(owner["rbac_intents"] == [], adopted)

    def test_astra_r8_controller_recreated_replacement_after_lost_post_survives(self) -> None:
        fc = FakeCluster(self.tmp, create_rbac_commit_then_fail="ClusterRole", replace_lost_rbac_without_nonce=True)
        rep = fc.run(teardown_timeout_s=0.3)
        owner = rep["namespace_owner"]
        name = sq.run_rbac_name(owner["run_id"])
        self.assertEqual(owner["rbac"], [], "the replacement's UID was never adopted")
        self.assertNotIn(f"/apis/rbac.authorization.k8s.io/v1/clusterroles/{name}", fc.raw_deletes())
        after = self.state(fc)
        self.assertIn(f"clusterrole.rbac.authorization.k8s.io/{name}", after["rbac"], "the replacement survives")
        self.assertTrue(after["ns"], "revocation unproven: the namespace DELETE is skipped")
        self.assertTrue(any("unresolved_rbac" in f for f in rep["failures"]), rep["failures"])
        self.assertEqual((rep["verdict"], rep["counts_for_gate"]), ("FAIL", False))


class AstraR8UnresolvedRbacIntentTests(TmpCase):
    """R8 P1-4: a 404 after a lost POST never certifies the intent resolved."""

    def state(self, fc: FakeCluster) -> dict[str, Any]:
        return json.loads(fc.state_path.read_text())

    def test_astra_r8_absent_after_client_timeout_stays_unresolved_and_fails(self) -> None:
        fc = FakeCluster(self.tmp, create_rbac_rc=1)
        rep = fc.run(teardown_timeout_s=0.3)
        owner = rep["namespace_owner"]
        name = sq.run_rbac_name(owner["run_id"])
        self.assertEqual(owner["rbac_intents"], [{"kind": "ClusterRole", "name": name, "state": "sent"}],
                         "the intent is kept, never dropped on a single 404")
        td = rep["teardown"]
        self.assertEqual(td["unresolved_rbac"], [{"kind": "ClusterRole", "name": name, "state": "sent"}])
        self.assertFalse(td["delete_ok"])
        self.assertTrue(td["delete"].get("skipped"), td)
        self.assertTrue(any(f.startswith("unresolved_rbac") for f in rep["failures"]), rep["failures"])
        self.assertEqual((rep["verdict"], rep["counts_for_gate"]), ("FAIL", False))

    def test_astra_r8_post_committing_after_the_first_404_is_adopted_and_revoked(self) -> None:
        fc = FakeCluster(self.tmp, create_rbac_commit_late="ClusterRole")
        with mock.patch.object(sq, "RBAC_CONFIRM_INTERVAL_S", 0.05, create=True):
            rep = fc.run(teardown_timeout_s=5.0)
        owner = rep["namespace_owner"]
        name = sq.run_rbac_name(owner["run_id"])
        td = rep["teardown"]
        self.assertEqual(owner["rbac_intents"], [], "resolved once our nonce-carrying object materialized")
        self.assertEqual([r.get("adopted") for r in owner["rbac"]], ["sent-create-intent"])
        self.assertEqual([d["ok"] for d in td["rbac_recheck_deletes"]], [True], td)
        self.assertEqual(self.state(fc)["rbac"], [], "the late-committed grant was revoked by its UID")
        self.assertIs(td["rbac_revoked"], True)
        self.assertEqual(td["unresolved_rbac"], [])
        self.assertEqual(fc.raw_deletes()[-1], "/api/v1/namespaces/sonobuoy", "namespace deleted only after revocation was proven")
        self.assertIn(f"/apis/rbac.authorization.k8s.io/v1/clusterroles/{name}", fc.raw_deletes())


class AstraR8NamespaceAfterRevocationTests(TmpCase):
    """R8 P1-5: the namespace DELETE is issued only once our RBAC is PROVEN gone."""

    def state(self, fc: FakeCluster) -> dict[str, Any]:
        return json.loads(fc.state_path.read_text())

    def test_astra_r8_failed_or_finalizer_held_revocation_skips_the_namespace_delete(self) -> None:
        for label, override in (("DELETE fails", {"rbac_delete_rc": 1}), ("held by finalizer", {"rbac_delete_held": True})):
            with self.subTest(label):
                fc = FakeCluster(pathlib.Path(tempfile.mkdtemp(dir=self.tmp)), **override)
                with mock.patch.object(sq, "RBAC_CONFIRM_INTERVAL_S", 0.05, create=True):
                    rep = fc.run(teardown_timeout_s=0.3)
                td = rep["teardown"]
                self.assertNotIn("/api/v1/namespaces/sonobuoy", fc.raw_deletes(), "no namespace DELETE with a live grant")
                self.assertTrue(td["delete"].get("skipped"), td)
                self.assertIs(td["rbac_revoked"], False)
                self.assertTrue(any("STILL LIVE" in p for p in td["rbac_unproven"]), td["rbac_unproven"])
                after = self.state(fc)
                self.assertTrue(after["ns"], "the namespace is kept: a recreated one can never inherit the grant")
                self.assertTrue(any("DELETE skipped" in f for f in rep["failures"]), rep["failures"])
                self.assertEqual((rep["verdict"], rep["counts_for_gate"]), ("FAIL", False))

    def test_replaced_rbac_counts_as_gone_by_different_uid(self) -> None:
        owner = {"rbac": [{"kind": "ClusterRole", "name": "n", "uid": "ours"}]}
        for doc, live in ((None, False), ({"kind": "ClusterRole", "metadata": {"name": "n", "uid": "other"}}, False),
                          ({"kind": "ClusterRole", "metadata": {"name": "n", "uid": "ours"}}, True),
                          ({"kind": "ClusterRole", "metadata": {"name": "n"}}, True)):
            with self.subTest(doc=doc), mock.patch.object(sq, "read_rbac_doc", return_value=(doc, "")):
                self.assertEqual(bool(sq.rbac_claims_still_live(None, owner)), live)  # type: ignore[arg-type]
        with mock.patch.object(sq, "read_rbac_doc", return_value=(None, "cannot read")):
            self.assertTrue(sq.rbac_claims_still_live(None, owner))  # type: ignore[arg-type]


class AstraR8LeaderLostTests(TmpCase):
    """R8 P1-6: once the leader is reaped, nothing is signalled or scanned by its numeric PGID."""

    def setUp(self) -> None:
        super().setUp()
        del sq.PROCESS_TEARDOWN_PROBLEMS[:]
        self.addCleanup(lambda: sq.PROCESS_TEARDOWN_PROBLEMS.clear())

    def no_pgid_use(self) -> contextlib.ExitStack:
        stack = contextlib.ExitStack()
        stack.enter_context(mock.patch.object(sq.os, "killpg", side_effect=AssertionError("killpg on an unpinned PGID")))
        stack.enter_context(mock.patch.object(sq, "_group_members", side_effect=AssertionError("/proc scanned by an unpinned PGID")))
        return stack

    def test_astra_r8_reaped_leader_aborts_and_records_leader_lost(self) -> None:
        for how in ("reaped by Popen", "reaped behind Popen's back"):
            with self.subTest(how):
                del sq.PROCESS_TEARDOWN_PROBLEMS[:]
                proc = subprocess.Popen(["true"], start_new_session=True)
                if how == "reaped by Popen":
                    proc.wait()
                else:
                    os.waitpid(proc.pid, 0)
                with self.no_pgid_use():
                    self.assertEqual(sq._kill_group(proc, grace=0.2), sq.LEADER_LOST)
                self.assertEqual(len(sq.PROCESS_TEARDOWN_PROBLEMS), 1)
                self.assertIn(sq.LEADER_LOST, sq.PROCESS_TEARDOWN_PROBLEMS[0])

    def test_astra_r8_leader_reaped_mid_escalation_stops_signalling(self) -> None:
        proc = subprocess.Popen(["sh", "-c", 'trap "" TERM; exec sleep 60'], start_new_session=True)
        self.addCleanup(lambda: proc.returncode is None and os.killpg(proc.pid, signal.SIGKILL))
        time.sleep(0.2)
        calls: list[int] = []
        real_killpg = os.killpg

        def killpg(pgid: int, sig: int) -> None:
            calls.append(sig)
            real_killpg(pgid, sig)
            if sig == signal.SIGTERM:
                real_killpg(pgid, signal.SIGKILL)
                proc.wait()  # someone else reaps the leader during the grace period

        with mock.patch.object(sq.os, "killpg", killpg):
            self.assertEqual(sq._kill_group(proc, grace=0.5), sq.LEADER_LOST)
        self.assertEqual(calls, [signal.SIGTERM], "SIGKILL is never sent to the now-unpinned PGID")

    def test_astra_r8_leader_lost_is_a_fail_in_the_published_report(self) -> None:
        def run_local(_a: Any) -> dict[str, Any]:
            proc = subprocess.Popen(["true"], start_new_session=True)
            proc.wait()
            sq._kill_group(proc, grace=0.1)
            return pass_report()

        out = self.tmp / "report.json"
        with recording_signal_guard(), mock.patch.object(sq, "run_local", run_local), contextlib.redirect_stdout(io.StringIO()):
            rc = sq.main(["--kubeconfig", __file__, "--report-out", str(out)])
        rep = json.loads(out.read_text())
        self.assertEqual((rc, rep["verdict"], rep["counts_for_gate"]), (1, "FAIL", False))
        self.assertTrue(any(sq.LEADER_LOST in f for f in rep["failures"]), rep["failures"])


class AstraR8TimeoutCleanupCancellationTests(TmpCase):
    """R8 P1-7: a signal during timeout cleanup never skips SIGKILL escalation or the reap."""

    def test_astra_r8_sigterm_during_kill_group_grace_still_escalates_and_reaps(self) -> None:
        spawned: list[subprocess.Popen[Any]] = []
        real_popen = subprocess.Popen
        real_kill_group = sq._kill_group
        fired: list[int] = []

        def popen(argv: list[str], **kw: Any) -> subprocess.Popen[Any]:
            proc = real_popen(argv, **kw)
            spawned.append(proc)
            self.addCleanup(lambda: proc.returncode is None and os.killpg(proc.pid, signal.SIGKILL))
            return proc

        def kill_group(proc: Any, *a: Any, **k: Any) -> Any:
            if not fired:
                fired.append(1)
                os.kill(os.getpid(), signal.SIGTERM)  # the first cancellation lands in the grace period
            return real_kill_group(proc, *a, **k)

        with cancellation_installed(), mock.patch.object(sq.subprocess, "Popen", popen), \
                mock.patch.object(sq, "_kill_group", kill_group), mock.patch.object(sq, "KILL_GRACE_S", 0.5), \
                mock.patch.object(sq, "DRAIN_TIMEOUT_S", 1.0):
            with self.assertRaises(SystemExit) as cm:
                sq.run_cmd(["sh", "-c", 'trap "" TERM; exec sleep 60'], dict(os.environ), timeout=0.3)
            self.assertFalse(sq.CANCEL.deferring, "the caller's deferral state is restored")
        self.assertEqual(fired, [1])
        self.assertEqual(cm.exception.code, 128 + signal.SIGTERM, "the cancellation is delivered once cleanup finished")
        self.assertIsNotNone(spawned[0].returncode, "SIGKILL escalation ran and the leader was reaped")
        self.assertEqual(spawned[0].returncode, -signal.SIGKILL)
        self.assertFalse(sq._group_alive(spawned[0].pid))

    def test_caller_deferral_is_preserved(self) -> None:
        with cancellation_installed():
            sq.CANCEL.deferring = True
            res = sq.run_cmd(["true"], dict(os.environ), timeout=10)
            self.assertTrue(sq.CANCEL.deferring)
            sq.CANCEL.deferring = False
        self.assertEqual(res["rc"], 0)


class AstraR8TarCloseCancellationTests(TmpCase):
    """R8 P1-8: not one byte reaches the SSH pipe after a cancellation, also from `tf.close()`."""

    def test_astra_r8_cancel_at_tar_close_writes_zero_bytes_afterwards(self) -> None:
        small = self.tmp / "small.bin"
        small.write_bytes(b"x" * 100)
        r, w = os.pipe()
        self.addCleanup(_close_quiet, r)
        self.addCleanup(_close_quiet, w)
        pipe = sq._ExactPipeWriter(w, 1 << 30)
        real_close = tarfile.TarFile.close
        marks: list[int] = []

        def close(tf_self: Any) -> None:
            marks.append(pipe.n)
            os.kill(os.getpid(), signal.SIGTERM)  # cancellation lands as close() starts its flush
            return real_close(tf_self)

        with cancellation_installed(), mock.patch.object(tarfile.TarFile, "close", close):
            with self.assertRaises(SystemExit) as cm:
                sq.write_stage_tar(pipe, [(small, "bin/small", 0o600)])
            code = cm.exception.code
            del cm
            gc.collect()  # `_Stream.__del__` must not flush either
        gc.collect()
        self.assertEqual(code, 128 + signal.SIGTERM)
        self.assertTrue(pipe.aborted)
        self.assertEqual(pipe.n, marks[0], "zero bytes written after the cancellation")
        os.set_blocking(r, False)
        try:
            data = os.read(r, 1 << 20)
        except BlockingIOError:
            data = b""
        self.assertEqual(len(data), marks[0])

    def test_writer_refuses_bytes_once_a_cancellation_is_recorded(self) -> None:
        r, w = os.pipe()
        self.addCleanup(_close_quiet, r)
        self.addCleanup(_close_quiet, w)
        pipe = sq._ExactPipeWriter(w, 1 << 20)
        with cancellation_installed():
            sq.CANCEL.deferring = True
            os.kill(os.getpid(), signal.SIGTERM)
            time.sleep(0.05)
            pipe.write(b"y" * 3072)
            sq.CANCEL.deferring = False
        self.assertTrue(pipe.aborted)
        self.assertEqual(pipe.n, 0)

    def test_astra_r8_run_remote_closes_the_raw_lifeline_before_cancel_remote(self) -> None:
        big = self.tmp / "big.bin"
        big.write_bytes(os.urandom(1 << 16) * 64)
        r, w = os.pipe()
        self.addCleanup(_close_quiet, r)
        timer = threading.Timer(20.0, _close_quiet, (r,))
        timer.start()
        self.addCleanup(timer.cancel)
        seen: list[bool] = []
        procs: list[_StalledSshProc] = []

        def cancel_remote(proc: Any, timeout: float) -> dict[str, Any]:
            # Astra R9 P1-1: closed AND detached before the bounded communicate().
            seen.append(proc.stdin is None and procs[0].raw_stdin.closed)
            return {"lifeline_closed": True}

        def popen(*_a: Any, **_k: Any) -> _StalledSshProc:
            procs.append(_StalledSshProc(w))
            procs[-1].raw_stdin = procs[-1].stdin
            return procs[-1]

        main = threading.get_ident()
        args = sq.parse_args(["--ssh-host", "node", "--bin-dir", str(self.tmp)])
        with mock.patch.object(sq, "stage_files", lambda _b: [(big, "bin/big", 0o600)]), \
                mock.patch.object(sq.subprocess, "Popen", popen), \
                mock.patch.object(sq, "cancel_remote", cancel_remote), recording_signal_guard():
            killer = threading.Timer(0.5, lambda: signal.pthread_kill(main, signal.SIGTERM))
            killer.start()
            self.addCleanup(killer.cancel)
            with self.assertRaises(SystemExit):
                sq.run_remote(args)
        self.assertEqual(seen, [True], "the raw SSH stdin fd is closed before the bounded remote teardown wait")


class AstraR8AtomicRestoreTests(unittest.TestCase):
    """R8 P1-9: handler restoration is atomic under a kernel signal mask (real signal delivery)."""

    def test_astra_r8_real_sigterm_between_two_handler_restores_is_never_lost(self) -> None:
        for deferring in (True, False):
            with self.subTest(deferring=deferring), recording_signal_guard() as seen:
                prev = {s: signal.getsignal(s) for s in sq.Cancellation.SIGNALS}
                c = sq.Cancellation()
                c.install()
                c.deferring = deferring
                real_signal = signal.signal
                calls: list[int] = []

                def restoring(signum: int, handler: Any) -> Any:
                    old = real_signal(signum, handler)
                    calls.append(signum)
                    if len(calls) == 1:
                        # A REAL SIGTERM right after its handler was restored, before the loop finished.
                        signal.pthread_kill(threading.main_thread().ident, signal.SIGTERM)
                    return old

                with mock.patch.object(sq.signal, "signal", restoring):
                    with self.assertRaises(SystemExit) as cm:
                        c.release()
                self.assertEqual(calls[0], signal.SIGTERM, "SIGTERM's handler is restored first")
                self.assertEqual(cm.exception.code, 128 + signal.SIGTERM, "the signal is drained into restore(), never missed")
                self.assertEqual(seen, [], "the restored (previous) handler never received it mid-restoration")
                self.assertEqual({s: signal.getsignal(s) for s in prev}, prev)
                self.assertEqual(signal.pthread_sigmask(signal.SIG_BLOCK, []) & set(sq.Cancellation.SIGNALS), set(),
                                 "the mask is lifted again")
                self.assertEqual((c.installed, c.pending), (False, []))

    def test_signal_after_restoration_reaches_the_previous_handler(self) -> None:
        with recording_signal_guard() as seen:
            c = sq.Cancellation()
            c.install()
            self.assertEqual(c.restore(), [])
            signal.pthread_kill(threading.main_thread().ident, signal.SIGHUP)
            time.sleep(0.05)
        self.assertEqual(seen, [signal.SIGHUP])

    def test_lifeline_thread_blocks_the_cancellation_signals(self) -> None:
        masks: list[set[int]] = []
        real_thread = threading.Thread

        class Spy(real_thread):  # type: ignore[misc, valid-type]
            def run(self) -> None:
                masks.append(signal.pthread_sigmask(signal.SIG_BLOCK, []))

        with mock.patch.object(threading, "Thread", Spy):
            sq.start_stdin_lifeline()
        for _ in range(100):
            if masks:
                break
            time.sleep(0.01)
        self.assertTrue(set(sq.Cancellation.SIGNALS) <= masks[0], masks)
        self.assertEqual(signal.pthread_sigmask(signal.SIG_BLOCK, []) & set(sq.Cancellation.SIGNALS), set())


class AstraR8JunitSuiteMembershipTests(TmpCase):
    """R8 P1-10: only direct `<testcase>` children of a validated top-level `<testsuite>` count."""

    def judge(self, data: bytes) -> list[str]:
        return sq.judge_junit(sq.summarize_junit([sq.parse_junit(data, "junit_01.xml")]))

    def test_astra_r8_testcase_directly_under_testsuites_never_counts(self) -> None:
        flat = junit_xml([("[sig-x] unrelated [Conformance]", "failed", 0.1, '<failure message="boom"/>')]).decode()
        stray = (f'<testcase name="{QUICK_TEST}" status="passed" time="1"></testcase>'
                 '<testcase name="[sig-y] other [Conformance]" status="passed" time="1"></testcase>')
        doc = flat.replace("</testsuites>", stray + "</testsuites>").encode()
        summary = sq.summarize_junit([sq.parse_junit(doc, "j")])
        self.assertEqual(summary["total"], 1, "only the suite's own testcase counts")
        self.assertFalse(summary["quick_focus_passed"], "a stray passing case never satisfies the focus test")
        got = self.judge(doc)
        self.assertTrue(any("2 <testcase> element(s) under <testsuites>" in f for f in got), got)

    def test_astra_r8_report_with_only_stray_cases_fails(self) -> None:
        rows = "".join(f'<testcase name="{n}" status="passed" time="1"></testcase>' for n, *_ in PASSING_CASES)
        doc = f'<testsuites tests="4" failures="0" errors="0">{rows}</testsuites>'.encode()
        got = self.judge(doc)
        self.assertTrue(any("0 specs ran" in f for f in got), got)
        self.assertTrue(any("outside a validated top-level <testsuite>" in f for f in got), got)

    def test_testcase_under_a_non_suite_element_is_refused(self) -> None:
        flat = junit_xml(PASSING_CASES).decode()
        doc = flat.replace("  </testsuite>", '<system-out><testcase name="hidden" status="passed"/></system-out></testsuite>').encode()
        got = self.judge(doc)
        self.assertTrue(any("under <system-out>" in f for f in got), got)
        self.assertEqual(sq.summarize_junit([sq.parse_junit(doc, "j")])["total"], len(PASSING_CASES))

    def test_valid_reports_still_pass(self) -> None:
        self.assertEqual(self.judge(junit_xml(PASSING_CASES)), [])
        self.assertEqual(self.judge(ginkgo_junit(PASSING_CASES, GINKGO_OK)), [])
        bare = junit_xml(PASSING_CASES).decode()
        suite = bare[bare.index("<testsuite "):bare.index("</testsuites>")].strip()
        self.assertEqual(self.judge(suite.encode()), [], "a bare <testsuite> root is itself validated")


class AstraR8SshExitStatusTests(TmpCase):
    """R8 P1-11: the exit status is derived locally; a FAIL never exits 0."""

    def test_astra_r8_exit_status_never_trusts_the_report(self) -> None:
        cases = [
            ({"verdict": "FAIL", "cancelled": {"signal": 15, "exit_status": 0}}, 128 + 15),
            ({"verdict": "FAIL", "cancelled": {"signal": 1, "exit_status": 0}}, 128 + 1),
            ({"verdict": "FAIL", "cancelled": {"signal": 2}}, 128 + 2),
            ({"verdict": "FAIL", "cancelled": {"signal": 9, "exit_status": 137}}, 1),
            ({"verdict": "FAIL", "cancelled": {"signal": 0, "exit_status": 0}}, 1),
            ({"verdict": "FAIL", "cancelled": {"signal": True, "exit_status": 0}}, 1),
            ({"verdict": "FAIL", "cancelled": {"signal": "15", "exit_status": 0}}, 1),
            ({"verdict": "FAIL", "cancelled": "yes"}, 1),
            ({"verdict": "PASS", "cancelled": {"signal": 15, "exit_status": 0}}, 128 + 15),
            ({"verdict": "PASS", "cancelled": None}, 1),
            ({"verdict": "FAIL"}, 1),
            ({"verdict": "PASS"}, 0),
        ]
        for report, want in cases:
            with self.subTest(report=report):
                self.assertEqual(sq.exit_status(report), want)

    def test_astra_r8_remote_fail_with_forged_exit_status_zero_exits_nonzero(self) -> None:
        for cancelled, want_rc in (({"signal": 0, "exit_status": 0}, 1), ({"signal": 15, "exit_status": 0}, 128 + 15)):
            with self.subTest(cancelled=cancelled):
                report = {"gate": sq.GATE, "verdict": "FAIL", "counts_for_gate": False, "failures": ["x"], "cancelled": cancelled}
                out = self.tmp / "report.json"

                def popen(argv: list[str], **_kw: Any) -> _FakeSshProc:
                    return _FakeSshProc(json.dumps(report).encode(), 0)

                with mock.patch.object(sq.subprocess, "Popen", popen), mock.patch.object(sq, "write_stage_tar", lambda f, files: None), \
                        recording_signal_guard(), contextlib.redirect_stdout(io.StringIO()):
                    rc = sq.main(["--ssh-host", "node", "--bin-dir", "bin", "--report-out", str(out)])
                rep = json.loads(out.read_text())
                self.assertEqual(rc, want_rc)
                self.assertNotEqual(rc, 0)
                self.assertEqual((rep["verdict"], rep["counts_for_gate"]), ("FAIL", False))

    def test_remote_pass_carrying_a_cancelled_record_is_forced_to_fail(self) -> None:
        rep, _ = run_remote_with({"gate": sq.GATE, "verdict": "PASS", "counts_for_gate": True, "failures": [],
                                  "cancelled": {"signal": 99, "exit_status": 0}}, 0)
        self.assertEqual((rep["verdict"], rep["counts_for_gate"]), ("FAIL", False))
        self.assertTrue(any("invalid cancellation record" in f for f in rep["failures"]), rep["failures"])
        self.assertEqual(sq.exit_status(rep), 1)


class _Py312Popen(subprocess.Popen):  # type: ignore[type-arg]
    """CPython 3.10/3.12 `communicate()`: it flushes a still-attached stdin
    first and raises `ValueError` when that stdin is CLOSED (3.14 ignores it);
    `communicate()` then marks communication started without creating its
    output map, so a second call raises `AttributeError`."""

    def _communicate(self, input: Any, endtime: Any, orig_timeout: Any) -> Any:  # noqa: A002
        if self.stdin and not self._communication_started and self.stdin.closed:
            raise ValueError("I/O operation on closed file.")
        return super()._communicate(input, endtime, orig_timeout)


FAKE_SSH_EXIT_255 = r"""
import os, sys
os.read(0, 16)  # accept a few staging bytes, then the transport dies
os._exit(255)
"""


class AstraR9SshTransportTests(TmpCase):
    """R9 P1-1 / P1-2: SSH cancellation and transport failure during the upload."""

    def test_astra_r9_p1_1_py312_communicate_with_closed_stdin_never_kills_ssh(self) -> None:
        # Emulated 3.10/3.12 semantics: confirm the stand-in reproduces the bug first.
        probe = _Py312Popen(["sh", "-c", "cat >/dev/null"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            start_new_session=True, bufsize=0)
        probe.stdin.close()
        with self.assertRaises(ValueError):
            probe.communicate(timeout=5)
        with self.assertRaises(AttributeError):
            probe.communicate(timeout=5)
        os.killpg(probe.pid, signal.SIGKILL)
        probe.wait()
        probe.stdout.close()
        for pre_closed in (True, False):
            with self.subTest(stdin_closed_by_caller=pre_closed):
                # A remote that only exits once its lifeline (stdin) hits EOF and then runs a teardown.
                proc = _Py312Popen(["sh", "-c", "cat >/dev/null; sleep 0.3; echo teardown-done"], stdin=subprocess.PIPE,
                                   stdout=subprocess.PIPE, start_new_session=True, bufsize=0)
                self.addCleanup(lambda p=proc: p.returncode is None and os.killpg(p.pid, signal.SIGKILL))
                if pre_closed:
                    proc.stdin.close()  # exactly what run_remote's cancellation path did before R9
                with mock.patch.object(sq, "_kill_group", side_effect=AssertionError("ssh killed before the remote teardown")):
                    rec = sq.cancel_remote(proc, timeout=10)
                self.assertIsNone(proc.stdin, "the closed stdin is detached before communicate()")
                self.assertEqual((rec["lifeline_closed"], rec["ssh_exited"], rec["rc"]), (True, True, 0), rec)
                self.assertNotIn("error", rec)

    def test_astra_r9_p1_1_run_remote_detaches_stdin_before_cancel_remote(self) -> None:
        seen: list[Any] = []

        def cancel_remote(proc: Any, timeout: float) -> dict[str, Any]:
            seen.append(proc.stdin)
            return {"lifeline_closed": True, "rc": 255}

        class Proc(_FakeSshProc):
            def wait(self, timeout: float | None = None) -> int:
                raise OSError(errno.EIO, "boom")

        args = sq.parse_args(["--ssh-host", "node", "--bin-dir", "bin"])
        with mock.patch.object(sq.subprocess, "Popen", lambda *a, **k: Proc(b"", 0)), \
                mock.patch.object(sq, "write_stage_tar", lambda f, files: None), \
                mock.patch.object(sq, "cancel_remote", cancel_remote), recording_signal_guard():
            with self.assertRaises(sq.GateError):
                sq.run_remote(args)
        self.assertEqual(seen, [None])

    def test_astra_r9_p1_2_ssh_exit_255_during_upload_replaces_a_previous_pass_with_a_fail(self) -> None:
        fakebin = self.tmp / "fakebin"
        fakebin.mkdir()
        ssh = fakebin / "ssh"
        ssh.write_text(f"#!{sys.executable}\n{FAKE_SSH_EXIT_255}")
        ssh.chmod(0o700)
        bins = self.tmp / "bins"
        bins.mkdir()
        for b in sq.REQUIRED_BINS:
            (bins / b).write_bytes(os.urandom(1 << 18))  # >> pipe capacity: the upload hits EPIPE
        out = self.tmp / "report.json"
        out.write_text(json.dumps(pass_report()) + "\n")  # a previous run's PASS
        buf = io.StringIO()
        with recording_signal_guard() as seen, contextlib.redirect_stdout(buf), \
                mock.patch.dict(os.environ, {"PATH": f"{fakebin}{os.pathsep}{os.environ.get('PATH', '')}"}):
            rc = sq.main(["--ssh-host", "node", "--bin-dir", str(bins), "--report-out", str(out)])
        self.assertEqual(seen, [])
        self.assertEqual(rc, 1)
        shown = json.loads(buf.getvalue())
        published = json.loads(out.read_text())
        self.assertEqual(shown, published, "stdout shows exactly the published report")
        self.assertEqual((published["verdict"], published["counts_for_gate"], published["mode"]), ("FAIL", False, "ssh"))
        self.assertTrue(any("stage upload over ssh failed" in f and "rc=255" in f for f in published["failures"]),
                        published["failures"])

    def test_astra_r9_p1_2_any_unexpected_harness_error_is_a_published_fail(self) -> None:
        out = self.tmp / "report.json"
        out.write_text(json.dumps(pass_report()) + "\n")
        buf = io.StringIO()
        with recording_signal_guard(), contextlib.redirect_stdout(buf), \
                mock.patch.object(sq, "run_local", side_effect=BrokenPipeError(errno.EPIPE, "Broken pipe")):
            rc = sq.main(["--kubeconfig", __file__, "--report-out", str(out)])
        self.assertEqual(rc, 1)
        published = json.loads(out.read_text())
        self.assertEqual(json.loads(buf.getvalue()), published)
        self.assertEqual(published["verdict"], "FAIL")
        self.assertTrue(any("BrokenPipeError" in f for f in published["failures"]), published["failures"])


class AstraR9RestoreIgnoredSignalTests(unittest.TestCase):
    """R9 P1-7: restoring a SIG_IGN disposition never erases a pending cancellation."""

    def test_astra_r9_sighup_kernel_pending_while_restoring_sig_ign_is_returned(self) -> None:
        with recording_signal_guard() as seen:
            signal.signal(signal.SIGHUP, signal.SIG_IGN)  # the previous owner ignores SIGHUP
            c = sq.Cancellation()
            c.install()
            real_block = sq.block_cancel_signals

            def block() -> Any:
                mask = real_block()
                signal.pthread_kill(threading.main_thread().ident, signal.SIGHUP)  # kernel-pending while blocked
                return mask

            with mock.patch.object(sq, "block_cancel_signals", block):
                self.assertEqual(c.restore(), [signal.SIGHUP], "snapshotted before SIG_IGN could discard it")
            self.assertIs(signal.getsignal(signal.SIGHUP), signal.SIG_IGN, "the previous disposition is restored")
            self.assertEqual(signal.pthread_sigmask(signal.SIG_BLOCK, []) & set(sq.Cancellation.SIGNALS), set())
        self.assertEqual(seen, [])

    def test_signal_arriving_during_the_swaps_is_still_drained(self) -> None:
        with recording_signal_guard() as seen:
            signal.signal(signal.SIGHUP, signal.SIG_IGN)
            c = sq.Cancellation()
            c.install()
            real_signal = signal.signal
            calls: list[int] = []

            def restoring(signum: int, handler: Any) -> Any:
                old = real_signal(signum, handler)
                calls.append(signum)
                if len(calls) == 1:
                    signal.pthread_kill(threading.main_thread().ident, signal.SIGHUP)  # before SIGHUP's own swap
                return old

            with mock.patch.object(sq.signal, "signal", restoring):
                self.assertEqual(c.restore(), [signal.SIGHUP])
            self.assertIs(signal.getsignal(signal.SIGHUP), signal.SIG_IGN)
        self.assertEqual(seen, [])


class AstraR9PublishedExitStatusTests(TmpCase):
    """R9 P2: the published `exit_status` always equals the process exit status."""

    def test_astra_r9_remote_cancelled_sigterm_with_forged_exit_status_zero_is_normalized(self) -> None:
        for cancelled, extra, want in (
            ({"signal": 15, "exit_status": 0}, {"exit_status": 0}, 128 + 15),
            ({"signal": 1, "exit_status": 0}, {}, 128 + 1),
            ({"signal": 99, "exit_status": 0}, {"exit_status": 0}, 1),
            ("yes", {}, 1),
        ):
            with self.subTest(cancelled=cancelled):
                report = {"gate": sq.GATE, "verdict": "FAIL", "counts_for_gate": False, "failures": ["x"],
                          "cancelled": cancelled, **extra}
                out = self.tmp / "report.json"
                buf = io.StringIO()
                with mock.patch.object(sq.subprocess, "Popen", lambda *a, **k: _FakeSshProc(json.dumps(report).encode(), 0)), \
                        mock.patch.object(sq, "write_stage_tar", lambda f, files: None), \
                        recording_signal_guard(), contextlib.redirect_stdout(buf):
                    rc = sq.main(["--ssh-host", "node", "--bin-dir", "bin", "--report-out", str(out)])
                rep = json.loads(out.read_text())
                self.assertEqual(rc, want)
                self.assertEqual(rep["cancelled"]["exit_status"], rc, rep["cancelled"])
                if "exit_status" in extra:
                    self.assertEqual(rep["exit_status"], rc)
                self.assertEqual(json.loads(buf.getvalue()), rep)
                self.assertEqual((rep["verdict"], rep["counts_for_gate"]), ("FAIL", False))


# ---------------------------------------------------------------------------
# PYTHONOPTIMIZE and redaction
# ---------------------------------------------------------------------------


class OptimizeAndRedactionTests(unittest.TestCase):
    SOURCES = (HERE / "test_sonobuoy_quick.py", HERE / "run.sh", HERE / "versions.json")

    def test_harness_has_no_assert_statements(self) -> None:
        tree = ast.parse((HERE / "test_sonobuoy_quick.py").read_text())
        self.assertEqual([n.lineno for n in ast.walk(tree) if isinstance(n, ast.Assert)], [])

    def test_verdicts_hold_under_python_optimize(self) -> None:
        code = (
            "import json, sys; sys.path.insert(0, sys.argv[1]); import test_sonobuoy_quick as sq\n"
            "assert False, 'asserts must be stripped here'\n"
            "out = {'optimize': sys.flags.optimize}\n"
            "try:\n    sq.verify_server_identity(json.loads(sys.argv[2]), False); out['identity'] = 'accepted'\n"
            "except sq.GateError: out['identity'] = 'rejected'\n"
            "out['empty'] = sq.judge_junit(sq.summarize_junit([]))\n"
            "out['zero'] = sq.judge_junit(sq.summarize_junit([sq.parse_junit(b'<testsuites/>', 'j')]))\n"
            "out['counts'] = sq.judge_status({'status': 'complete', 'plugins': [\n"
            "    {'plugin': 'e2e', 'node': 'global', 'status': 'complete', 'result_status': 'passed', 'result_counts': {'passed': 1}},\n"
            "    {'plugin': 'systemd-logs', 'node': 'n', 'status': 'complete', 'result_status': 'passed', 'result_counts': None}]}, ['n'])\n"
            "out['keep'] = sq.finalize_host_report({'verdict': 'PASS', 'counts_for_gate': True, 'failures': []}, None,\n"
            "    {'kept': True, 'removed': False, 'unmount': {'ok': True}})['counts_for_gate']\n"
            "print(json.dumps(out))\n"
        )
        for flag in ("-O", "-OO"):
            proc = subprocess.run([sys.executable, flag, "-B", "-c", code, str(HERE), json.dumps(K3S_VERSION)],
                                  capture_output=True, text=True, check=False)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            out = json.loads(proc.stdout)
            self.assertGreaterEqual(out["optimize"], 1)
            self.assertEqual(out["identity"], "rejected")
            self.assertTrue(out["empty"])
            self.assertTrue(any("0 specs ran" in f for f in out["zero"]))
            self.assertEqual(out["counts"], ["systemd-logs node 'n': result-counts missing"])
            self.assertIs(out["keep"], False)

    def test_no_hardcoded_hosts_addresses_or_keys(self) -> None:
        allowed_ips = {"0.0.0.0", "127.0.0.1", "10.96.0.10", "10.244.0.0"}
        for path in self.SOURCES:
            text = path.read_text()
            ips = set(re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", text)) - allowed_ips
            self.assertEqual(ips, set(), f"{path.name}: unexpected IP literals")
            for needle in ("ssh-ed25519", "ssh-rsa", "PRIVATE KEY", ".ts.net", "rk-test-node", "/home/", "homelab", "tailnet"):
                self.assertNotIn(needle, text, f"{path.name}: contains {needle!r}")



class FailureDiagnosticsTests(unittest.TestCase):
    """A teardown that never converges and a server that does not exit 0 on
    SIGTERM must leave evidence in the report: the run directory (and the
    server log in it) is removed by the teardown."""

    def test_leftover_diagnostics_capture_warning_events_and_pod_state(self) -> None:
        events = {"items": [
            {"involvedObject": {"kind": "Pod", "name": "sonobuoy"}, "reason": "FailedKillPod", "count": 7,
             "lastTimestamp": "2026-12-07T09:20:00Z", "message": "stop sandbox: " + "x" * 2000},
            {"involvedObject": {"kind": "Pod", "name": "sonobuoy"}, "reason": "FailedSync", "count": 1,
             "lastTimestamp": "2026-12-07T09:17:00Z", "message": "error syncing pod"},
        ]}
        pods = {"items": [{
            "metadata": {"name": "sonobuoy", "uid": "u1", "deletionTimestamp": "2026-12-07T09:16:46Z",
                         "deletionGracePeriodSeconds": 30},
            "status": {"phase": "Failed", "containerStatuses": [
                {"name": "kube-sonobuoy", "state": {"terminated": {"exitCode": 2}}}]},
        }]}
        seen: list[tuple[str, ...]] = []

        class Tools:
            def kubectl_run(self, *args: str, timeout: float = 60.0) -> dict[str, Any]:
                seen.append(args)
                doc = events if args[1] == "events" else pods
                return {"argv": ["kubectl", *args], "rc": 0, "stdout": json.dumps(doc), "stderr": "", "timed_out": False}

        diag = sq.leftover_diagnostics(Tools())  # type: ignore[arg-type]
        self.assertIn(("get", "events", "--field-selector", "type=Warning", "-n", sq.SONOBUOY_NS, "-o", "json"), seen)
        self.assertEqual([e["reason"] for e in diag["warning_events"]], ["FailedSync", "FailedKillPod"], "oldest first")
        self.assertEqual(len(diag["warning_events"][1]["message"]), sq.DIAG_MESSAGE_LIMIT)
        self.assertEqual(diag["pods"][0]["phase"], "Failed")
        self.assertEqual(diag["pods"][0]["deletionGracePeriodSeconds"], 30)
        self.assertEqual(diag["pods"][0]["containers"], {"kube-sonobuoy": {"terminated": {"exitCode": 2}}})
        self.assertNotIn("errors", diag)

    def test_leftover_diagnostics_record_query_failures(self) -> None:
        class Tools:
            def kubectl_run(self, *args: str, timeout: float = 60.0) -> dict[str, Any]:
                return {"argv": ["kubectl", *args], "rc": 1, "stdout": "", "stderr": "connection refused", "timed_out": False}

        diag = sq.leftover_diagnostics(Tools())  # type: ignore[arg-type]
        self.assertEqual(len(diag["errors"]), 2)
        self.assertNotIn("pods", diag)

    def test_verified_teardown_runs_no_diagnostics(self) -> None:
        with mock.patch.object(sq, "verify_teardown", return_value={"verified": True, "leftovers": []}), \
                mock.patch.object(sq, "leftover_diagnostics", side_effect=AssertionError("must not run")):
            self.assertEqual(sq.verify_teardown_diagnosed(None, 1.0, None), {"verified": True, "leftovers": []})  # type: ignore[arg-type]
        with mock.patch.object(sq, "verify_teardown", return_value={"verified": False, "leftovers": ["namespace: x"]}), \
                mock.patch.object(sq, "leftover_diagnostics", side_effect=RuntimeError("boom")):
            td = sq.verify_teardown_diagnosed(None, 1.0, None)  # type: ignore[arg-type]
        self.assertFalse(td["verified"])
        self.assertEqual(td["leftover_diagnostics"], {"errors": ["RuntimeError: boom"]})

    def test_server_log_excerpt_keeps_problem_lines_and_tail(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            log = pathlib.Path(d) / "server.log"
            lines = [f"info line {i}" for i in range(500)]
            lines[10] = "ts=1 level=error component=kubelet event=stop_failed error=\"remove sandbox: busy\""
            lines[20] = "error: shutdown failed: kubelet teardown"
            log.write_text("\n".join(lines) + "\n", encoding="utf-8")
            ex = sq.server_log_excerpt(log)
            self.assertIn("stop_failed", ex["problem_lines"])
            self.assertIn("shutdown failed", ex["problem_lines"])
            self.assertNotIn("info line 5\n", ex["problem_lines"])
            self.assertTrue(ex["tail"].endswith("info line 499"))
            self.assertIn("error", sq.server_log_excerpt(pathlib.Path(d) / "missing.log"))


if __name__ == "__main__":
    unittest.main()
