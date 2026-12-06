#!/usr/bin/env python3
"""Offline unit tests for tools/helm-chart-installs/test_helm_chart_installs.py
(PYTHONOPTIMIZE=1 safe).

The checks of the gate are pure functions over recorded evidence. These tests
build the evidence of a correct run (`good_evidence`) and then corrupt it the
way a broken server would — `--wait` returning early on install, upgrade, or
rollback; a timeout without running containers or probe failures; a failed
manifest read; an object left behind after plain or keep-history uninstall;
cross-pod traffic bypassing the backend ClusterIP; pre-existing or spoofed
CoreDNS; unsafe root acquisition/cleanup; broken stderr or failed teardown —
and require the matching check (and with it the run) to fail.
"""

from __future__ import annotations

import argparse
import base64
import copy
import gzip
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
import unittest
from typing import Any
from unittest import mock

TOOLS_DIR = pathlib.Path(__file__).resolve().parent
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

import test_helm_chart_installs as mod  # noqa: E402

T0 = 1_800_000_000.0  # wall-clock start of `helm install`
M0 = 1_000.0  # monotonic clock start of `helm install`
NS = "hci-helmX"
REL = mod.RELEASE
TOKEN = "rk-two-tier-token"
CLUSTER_DOMAIN = "cluster.local"
BACKEND_CLUSTER_IP = "10.96.0.7"
BACKEND_PORT = 8080
POD_IP_BACKEND = "10.244.0.9"
POD_IP_FRONTEND = "10.244.0.10"
CHECKSUM_V1 = mod.config_checksum("v1", TOKEN)
CHECKSUM_V2 = mod.config_checksum("v2", TOKEN)
HASH_V1 = "c6ddd6f6b"
HASH_V2 = "58c6f5d8dd"
BACKEND_HOST = mod.backend_host(REL, NS, CLUSTER_DOMAIN)

MANIFEST_V1 = "\n".join(
    [
        "---\nkind: ServiceAccount",
        "---\nkind: Secret",
        '---\nkind: ConfigMap\ndata:\n  message: "v1"',
        "---\nkind: Role",
        "---\nkind: RoleBinding",
        "---\nkind: Service",
        "---\nkind: Deployment",
    ]
)
MANIFEST_V2 = MANIFEST_V1.replace('message: "v1"', 'message: "v2"')


def ts(epoch: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(epoch))


def cmd(
    *display: str,
    rc: int | None = 0,
    stdout: str = "",
    stderr: str = "",
    start: float = T0,
    m_start: float = M0,
    duration: float = 0.1,
    js: Any = None,
) -> dict[str, Any]:
    rec: dict[str, Any] = {
        "step": "t",
        "tool": display[0],
        "argv": ["/bin/" + display[0], *display[1:]],
        "display": list(display),
        "rc": rc,
        "stdout": stdout,
        "stderr": stderr,
        "t_start": start,
        "t_end": start + duration,
        "m_start": m_start,
        "m_end": m_start + duration,
        "duration_s": duration,
    }
    if js is not None:
        rec["json"] = js
    return rec


def helm_managed(slot: str, fields: dict[str, Any] | None = None) -> dict[str, Any]:
    return {"manager": "helm", "operation": "Apply" if slot == "4" else "Update", "fieldsV1": fields or {"f:metadata": {}}}


def obj(name: str, slot: str, **extra: Any) -> dict[str, Any]:
    return {"metadata": {"name": name, "uid": f"uid-{name}", "managedFields": [helm_managed(slot)]}, **extra}


def template(checksum: str) -> dict[str, Any]:
    return {"metadata": {"annotations": {mod.CHECKSUM_ANNOTATION: checksum}}, "spec": {"containers": [{"name": "c"}]}}


def deployment(
    name: str,
    slot: str,
    checksum: str,
    revision: int,
    available: bool = True,
    oob: bool = False,
    generation: int | None = None,
    observed_generation: int | None = None,
    available_since: float = T0 + 6.0,
    updated: int = 1,
) -> dict[str, Any]:
    n = 1 if available else 0
    gen = revision if generation is None else generation
    seen = gen if observed_generation is None else observed_generation
    d = obj(
        name,
        slot,
        spec={"replicas": 1, "template": template(checksum)},
        status={
            "observedGeneration": seen,
            "replicas": 1,
            "updatedReplicas": updated,
            "readyReplicas": n,
            "availableReplicas": n,
            "conditions": [{"type": "Available", "status": "True" if available else "False", "lastTransitionTime": ts(available_since)}],
        },
    )
    d["metadata"].update(generation=gen, annotations={mod.REVISION_ANNOTATION: str(revision)})
    if oob and name.endswith("-backend"):
        d["metadata"]["annotations"][mod.OOB_ANNOTATION] = mod.OOB_VALUE
        d["spec"]["revisionHistoryLimit"] = mod.OOB_HISTORY_LIMIT
    return d


def replicaset(dep: str, suffix: str, replicas: int, checksum: str = CHECKSUM_V1, ready: int | None = None, available: int | None = None) -> dict[str, Any]:
    r = replicas if ready is None else ready
    a = r if available is None else available
    return {
        "metadata": {
            "name": f"{dep}-{suffix}",
            "uid": f"uid-{dep}-{suffix}",
            "labels": {"pod-template-hash": suffix},
            "ownerReferences": [{"kind": "Deployment", "name": dep, "uid": f"uid-{dep}"}],
        },
        "spec": {"replicas": replicas, "template": template(checksum)},
        "status": {"replicas": replicas, "readyReplicas": r, "availableReplicas": a},
    }


def pod(
    dep: str,
    suffix: str,
    created: float,
    ready_at: float,
    ready: bool = True,
    running: bool = True,
    phase: str | None = None,
    node_name: str | None = mod.NODE_NAME,
    pod_ip: str | None = None,
) -> dict[str, Any]:
    rs = f"{dep}-{suffix}"
    ip = pod_ip if pod_ip is not None else (POD_IP_BACKEND if dep.endswith("-backend") else POD_IP_FRONTEND)
    p_phase = phase if phase is not None else ("Running" if running else "Pending")
    c_state: dict[str, Any] = {"running": {"startedAt": ts(created)}} if running else {"waiting": {"reason": "ContainerCreating"}}
    spec: dict[str, Any] = {"containers": [{"name": "c"}]}
    if node_name is not None:
        spec["nodeName"] = node_name
    return {
        "metadata": {
            "name": f"{rs}-abcde",
            "uid": f"uid-pod-{rs}",
            "creationTimestamp": ts(created),
            "ownerReferences": [{"kind": "ReplicaSet", "name": rs, "uid": f"uid-{rs}"}],
        },
        "spec": spec,
        "status": {
            "phase": p_phase,
            "podIP": ip,
            "containerStatuses": [{"name": "c", "ready": ready, "state": c_state}] if (running or p_phase == "Running") else [],
            "conditions": [{"type": "Ready", "status": "True" if ready else "False", "lastTransitionTime": ts(ready_at)}],
        },
    }


def encode_release(rel: dict[str, Any]) -> str:
    return base64.b64encode(base64.b64encode(gzip.compress(json.dumps(rel).encode()))).decode()


def release_payload(slot: str, revision: int = 1, status: str = "deployed") -> dict[str, Any]:
    rel: dict[str, Any] = {
        "name": REL,
        "namespace": NS,
        "version": revision,
        "manifest": MANIFEST_V1,
        "info": {"status": status, "last_deployed": "2027-01-15T08:00:00.5Z"},
        "chart": {"metadata": {"name": "rk-two-tier", "version": "0.1.0"}},
    }
    if slot == "4":
        rel["apply_method"] = "ssa"
    return rel


def release_secret(revision: int, status: str, payload: dict[str, Any] | None = None, name: str = REL) -> dict[str, Any]:
    return {
        "metadata": {
            "name": mod.release_secret_name(name, revision),
            "uid": f"uid-secret-{name}-v{revision}",
            "labels": {"owner": "helm", "name": name, "status": status, "version": str(revision)},
        },
        "type": mod.RELEASE_SECRET_TYPE,
        "data": {"release": encode_release(payload) if payload else "<omitted>"},
    }


def snap(slot: str, release: str = REL, ns: str = NS, **kinds: list[dict[str, Any]]) -> dict[str, Any]:
    """A namespace snapshot: the namespace defaults plus `kinds`."""
    objects: dict[str, list[dict[str, Any]]] = {k: [] for k in mod.RESOURCES}
    objects["configmaps"].append({"metadata": {"name": "kube-root-ca.crt"}})
    objects["serviceaccounts"].append({"metadata": {"name": "default"}})
    for kind, items in kinds.items():
        objects[kind] = objects[kind] + items
    return {"t": T0, "namespace": ns, "objects": objects, "errors": {}}


def world(
    slot: str,
    release: str = REL,
    message: str = "v1",
    stage: str = "install",
    oob: bool = False,
    secrets: list[dict[str, Any]] | None = None,
    available: bool = True,
    running: bool = True,
    phase: str | None = None,
    node_name: str | None = mod.NODE_NAME,
    ns: str = NS,
) -> dict[str, Any]:
    """Snapshot of a release at `stage` (install | upgrade | rollback)."""
    checksum = {"install": CHECKSUM_V1, "upgrade": CHECKSUM_V2, "rollback": CHECKSUM_V1}[stage]
    revision = {"install": 1, "upgrade": 2, "rollback": 3}[stage]
    deps, rsets, pods = [], [], []
    for dep in mod.release_deployments(release):
        deps.append(deployment(dep, slot, checksum, revision, available=available, oob=oob))
        active = HASH_V2 if stage == "upgrade" else HASH_V1
        rsets.append(replicaset(dep, HASH_V1, 1 if active == HASH_V1 else 0, checksum=CHECKSUM_V1, ready=(1 if (active == HASH_V1 and available) else 0)))
        if stage != "install":
            rsets.append(replicaset(dep, HASH_V2, 1 if active == HASH_V2 else 0, checksum=CHECKSUM_V2, ready=(1 if (active == HASH_V2 and available) else 0)))
        pods.append(pod(dep, active, T0 + 0.4, T0 + 6.0, ready=available, running=running, phase=phase, node_name=node_name))
    cm = obj(f"{release}-config", slot, data={"message": message})
    if oob:
        cm["data"][mod.OOB_CM_KEY] = mod.OOB_VALUE
    names = mod.chart_objects(release)
    return snap(
        slot,
        release,
        ns=ns,
        deployments=deps,
        replicasets=rsets,
        pods=pods,
        configmaps=[cm],
        services=[obj(n, slot, spec={"clusterIP": BACKEND_CLUSTER_IP}) for n in names["services"]],
        serviceaccounts=[obj(n, slot) for n in names["serviceaccounts"]],
        roles=[obj(n, slot) for n in names["roles"]],
        rolebindings=[obj(n, slot) for n in names["rolebindings"]],
        secrets=[obj(n, slot, type="Opaque") for n in names["secrets"]] + (secrets or []),
        endpointslices=[
            {
                "metadata": {"name": f"{d}-x", "labels": {"kubernetes.io/service-name": d}},
                "endpoints": [{"addresses": [POD_IP_BACKEND if d.endswith("-backend") else POD_IP_FRONTEND], "conditions": {"ready": True}}],
            }
            for d in names["services"]
        ],
    )


def good_rollout(
    slot: str,
    op: str,
    t_start: float = T0,
    m_start: float = M0,
    duration: float = 6.5,
    base_rv: int = 100,
) -> dict[str, Any]:
    """A realistic recorded watch around one `--wait` command (`install` | `upgrade` | `rollback`)."""
    revision = mod.WAIT_OPS[op]
    checksum = CHECKSUM_V2 if op == "upgrade" else CHECKSUM_V1
    active_hash = HASH_V2 if op == "upgrade" else HASH_V1
    prev_checksum = CHECKSUM_V1 if op == "upgrade" else CHECKSUM_V2
    prev_hash = HASH_V1 if op == "upgrade" else HASH_V2
    prev_rev = revision - 1

    baseline: dict[str, list[dict[str, Any]]] = {k: [] for k in mod.WATCH_KINDS}
    if op != "install":
        for dep in mod.release_deployments(REL):
            baseline["deployments"].append(
                mod.slim_watch_object("deployments", deployment(dep, slot, prev_checksum, prev_rev, available=True, available_since=t_start - 10.0))
            )
            baseline["replicasets"].append(
                mod.slim_watch_object("replicasets", replicaset(dep, prev_hash, 1, checksum=prev_checksum, ready=1, available=1))
            )
            if op == "rollback":
                baseline["replicasets"].append(
                    mod.slim_watch_object("replicasets", replicaset(dep, HASH_V1, 0, checksum=CHECKSUM_V1, ready=0, available=0))
                )
            baseline["pods"].append(
                mod.slim_watch_object("pods", pod(dep, prev_hash, t_start - 15.0, t_start - 10.0, ready=True))
            )
        baseline["secrets"].append(mod.slim_watch_object("secrets", release_secret(prev_rev, "deployed")))

    rv = base_rv + 1
    events: list[dict[str, Any]] = []

    def push(kind: str, etype: str, raw: dict[str, Any], dt: float) -> None:
        nonlocal rv
        events.append(
            {
                "kind": kind,
                "type": etype,
                "rv": str(rv),
                "t_mono": m_start + dt,
                "t_wall": t_start + dt,
                "object": mod.slim_watch_object(kind, raw),
            }
        )
        rv += 1

    # 1. Helm writes pending release Secret and applies the new Deployment specs.
    pending_status = {"install": "pending-install", "upgrade": "pending-upgrade", "rollback": "pending-rollback"}[op]
    push("secrets", "ADDED", release_secret(revision, pending_status), 0.1)
    for dep in mod.release_deployments(REL):
        if op == "install":
            d_req = deployment(dep, slot, checksum, 1, available=False, generation=1, observed_generation=0, available_since=t_start + 0.2, updated=0)
            push("deployments", "ADDED", d_req, 0.2)
            push("replicasets", "ADDED", replicaset(dep, active_hash, 1, checksum=checksum, ready=0, available=0), 0.3)
        else:
            # Requested template applied, controller has not yet observed the new generation.
            d_req = deployment(dep, slot, checksum, prev_rev, available=True, generation=revision, observed_generation=prev_rev, available_since=t_start - 10.0, updated=1)
            push("deployments", "MODIFIED", d_req, 0.2)
            push("replicasets", "MODIFIED" if op == "rollback" else "ADDED", replicaset(dep, active_hash, 1, checksum=checksum, ready=0, available=0), 0.3)
        push("pods", "ADDED", pod(dep, active_hash, t_start + 0.4, t_start + 0.4, ready=False), 0.4)

    # 2. Pods become Ready, new ReplicaSets become available, Deployments finish rolling out.
    ready_dt = duration - 0.5
    for dep in mod.release_deployments(REL):
        push("pods", "MODIFIED", pod(dep, active_hash, t_start + 0.4, t_start + ready_dt, ready=True), ready_dt)
        push("replicasets", "MODIFIED", replicaset(dep, active_hash, 1, checksum=checksum, ready=1, available=1), ready_dt + 0.05)
        avail_t = t_start + ready_dt if op == "install" else t_start - 10.0
        d_ready = deployment(dep, slot, checksum, revision, available=True, generation=revision, observed_generation=revision, available_since=avail_t, updated=1)
        push("deployments", "MODIFIED", d_ready, ready_dt + 0.1)

    # 3. Only AFTER every Deployment is rolled out, Helm marks the release Secret `deployed`.
    push("secrets", "MODIFIED", release_secret(revision, "deployed"), duration - 0.1)
    # 4. Every workload watch stream demonstrates MVCC progress >= deployed_rv (via BOOKMARK).
    for kind in mod.WORKLOAD_WATCH_KINDS:
        events.append(
            {
                "kind": kind,
                "type": "BOOKMARK",
                "rv": str(rv),
                "t_mono": m_start + duration + 0.02,
                "t_wall": t_start + duration + 0.02,
                "object": {"metadata": {"resourceVersion": str(rv)}},
            }
        )
        rv += 1

    streams = {
        kind: {
            "list_rv": str(base_rv),
            "progress_rv": str(max(int(e["rv"]) for e in events if e["kind"] == kind)),
            "opened_mono": m_start - 0.05,
            "end": "stopped",
            "ended_mono": m_start + duration + 0.1,
        }
        for kind in mod.WATCH_KINDS
    }
    return {"namespace": NS, "t0_mono": m_start - 0.1, "baseline": baseline, "streams": streams, "events": events}


def history(*statuses: str) -> list[dict[str, Any]]:
    out = [{"revision": i + 1, "status": s, "chart": "rk-two-tier-0.1.0", "description": "x"} for i, s in enumerate(statuses)]
    if len(out) >= 3:
        out[2]["description"] = "Rollback to 1"
    return out


def wget_connect_text(host: str = BACKEND_HOST, ip: str = BACKEND_CLUSTER_IP, port: int = BACKEND_PORT) -> str:
    return (
        f"Connecting to {host}:{port} ({ip}:{port})\n"
        "saving to '/srv/www/.probe.42.body'\n"
        ".probe.42.body       100% |********************************|     2  0:00:00 ETA\n"
        "'/srv/www/.probe.42.body' saved\n"
    )


def backend_probe_text(
    payload: str = "v1",
    host: str = BACKEND_HOST,
    ip: str = BACKEND_CLUSTER_IP,
    port: int = BACKEND_PORT,
) -> str:
    return f"===CONNECT===\n{wget_connect_text(host=host, ip=ip, port=port)}\n===PAYLOAD===\n{payload}\n"


def good_evidence(slot: str, mode: str = mod.MODE_REAL) -> dict[str, Any]:
    """Evidence of a run in which the server behaved exactly like upstream."""
    version = {"3": "v3.22.1", "4": "v4.3.2"}[slot]
    payload = release_payload(slot)
    min_wait = 5 if mode == mod.MODE_REAL else 2
    t_up, m_up = T0 + 20.0, M0 + 20.0
    t_rb, m_rb = T0 + 40.0, M0 + 40.0

    wait_variant = mod.WAIT_VARIANT_REAL if mode == mod.MODE_REAL else mod.WAIT_VARIANT_FAKE
    wait_snap = world(
        slot,
        release=mod.WAIT_RELEASE,
        available=False,
        running=(mode == mod.MODE_REAL),
        phase=("Running" if mode == mod.MODE_REAL else "Pending"),
        node_name=(mod.NODE_NAME if mode == mod.MODE_REAL else None),
        ns=NS + "-wait",
    )
    backend_wait_pod = [p for p in wait_snap["objects"]["pods"] if p["metadata"]["name"].startswith(f"{mod.WAIT_RELEASE}-backend-")][0]
    wait_events = [
        {
            "involvedObject": {"kind": "Pod", "name": backend_wait_pod["metadata"]["name"], "uid": backend_wait_pod["metadata"]["uid"]},
            "reason": "Unhealthy",
            "message": "Readiness probe failed: command exited with status 1",
        }
    ]

    ev: dict[str, Any] = {
        "helm": {"slot": slot, "version": version},
        "mode": mode,
        "namespace": NS,
        "release": REL,
        "chart": {
            "name": "rk-two-tier",
            "version": "0.1.0",
            "message": "v1",
            "image": "x",
            "token": TOKEN,
            "cluster_domain": CLUSTER_DOMAIN,
            "replicas": {"backend": 1, "frontend": 1},
        },
        "helm_version": cmd("helm", "version", stdout=version),
        "install": {
            "cmd": cmd("helm", "install", REL, "chart", "--wait", "--timeout", "180s", stdout="STATUS: deployed\n", start=T0, m_start=M0, duration=6.5),
            "min_wait_s": min_wait,
            "at_return": world(slot, secrets=[release_secret(1, "deployed")]),
            "rollout": good_rollout(slot, "install", t_start=T0, m_start=M0, duration=6.5, base_rv=100),
            "rollout_seen_before_watch_closed": True,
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
            "cmd": cmd("helm", "upgrade", REL, "chart", "--wait", "--timeout", "180s", start=t_up, m_start=m_up, duration=6.2),
            "min_wait_s": min_wait,
            "message": "v2",
            "at_return": world(slot, message="v2", stage="upgrade", oob=True),
            "rollout": good_rollout(slot, "upgrade", t_start=t_up, m_start=m_up, duration=6.2, base_rv=200),
            "rollout_seen_before_watch_closed": True,
            "settled": world(slot, message="v2", stage="upgrade", oob=True, secrets=[release_secret(1, "superseded"), release_secret(2, "deployed")]),
            "settle": {"ok": True, "elapsed_s": 0.5, "timeout_s": 90.0},
            "history": cmd("helm", "history", js=history("superseded", "deployed")),
            "status": cmd("helm", "status", js={"name": REL, "version": 2, "info": {"status": "deployed"}}),
        },
        "rollback": {
            "cmd": cmd("helm", "rollback", REL, "1", "--wait", "--timeout", "180s", start=t_rb, m_start=m_rb, duration=6.0),
            "min_wait_s": min_wait,
            "at_return": world(slot, stage="rollback", oob=True),
            "rollout": good_rollout(slot, "rollback", t_start=t_rb, m_start=m_rb, duration=6.0, base_rv=300),
            "rollout_seen_before_watch_closed": True,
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
    plain_ns = NS + "-plain"
    ev["plain_uninstall"] = {
        "namespace": plain_ns,
        "release": mod.PLAIN_RELEASE,
        "install": cmd("helm", "install", mod.PLAIN_RELEASE, "chart", "--wait", "--timeout", "180s", stdout="STATUS: deployed\n", duration=6.1),
        "before": world(slot, release=mod.PLAIN_RELEASE, secrets=[release_secret(1, "deployed", name=mod.PLAIN_RELEASE)], ns=plain_ns),
        "status_before": cmd("helm", "status", mod.PLAIN_RELEASE, js={"name": mod.PLAIN_RELEASE, "version": 1, "info": {"status": "deployed"}}),
        "cmd": cmd("helm", "uninstall", mod.PLAIN_RELEASE, "--wait", "--timeout", "120s", stdout=f'release "{mod.PLAIN_RELEASE}" uninstalled\n'),
        "at_return": snap(slot, release=mod.PLAIN_RELEASE, ns=plain_ns),
        "final": snap(slot, release=mod.PLAIN_RELEASE, ns=plain_ns),
        "settle": {"ok": True, "elapsed_s": 2.0, "timeout_s": 90.0},
        "kubectl_owner_helm": cmd("kubectl", "get", "secret", js={"items": []}),
        "status": cmd("helm", "status", rc=1, stderr="Error: release: not found\n"),
        "list": cmd("helm", "list", js=[]),
        "list_uninstalled": cmd("helm", "list", "--uninstalled", js=[]),
    }
    ev["wait_timeout"] = {
        "variant": wait_variant,
        "namespace": NS + "-wait",
        "release": mod.WAIT_RELEASE,
        "timeout_s": 20,
        "cmd": cmd("helm", "install", "--wait", "--timeout", "20s", rc=1, stderr=f"Error: INSTALLATION FAILED: {mod.TIMEOUT_TEXT}\n", duration=20.2),
        "at_return": wait_snap,
        "events": cmd("kubectl", "get", "events", js={"items": wait_events}),
        "status": cmd("helm", "status", js={"name": mod.WAIT_RELEASE, "info": {"status": "failed"}}),
        "uninstall": cmd("helm", "uninstall", "--wait"),
        "final": snap(slot, release=mod.WAIT_RELEASE, ns=NS + "-wait"),
        "settle": {"ok": True, "elapsed_s": 2.0, "timeout_s": 90.0},
    }
    if mode == mod.MODE_REAL:
        ev["cross_pod"] = {
            "expected": {"install": "v1", "upgrade": "v2", "rollback": "v1"},
            "observed": {
                stage: {
                    "status": 200,
                    "body": backend_probe_text(payload=body),
                    "frontend_pod_ip": POD_IP_FRONTEND,
                    "backend_service": {"cluster_ip": BACKEND_CLUSTER_IP, "port": BACKEND_PORT},
                    "backend_pod_ips": [POD_IP_BACKEND],
                    "backend_host": BACKEND_HOST,
                    "backend_endpoint_ready": True,
                }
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


class TestWaitOrderingFinding1(EvidenceCase):
    """Finding 1 (P0): EC2 proves requested revision is rolled out before Helm
    exits for install, upgrade, and rollback — never masked by settle polls."""

    def test_install_frontend_available_after_helm_exit_fails(self) -> None:
        """Reviewer's exact mutation: frontend Deployment becomes Available after Helm exits."""
        for slot in mod.HELM_SLOTS:
            ev = good_evidence(slot)
            events = ev["install"]["rollout"]["events"]
            dep_ev = [e for e in events if e["kind"] == "deployments" and e["object"]["metadata"].get("name") == f"{REL}-frontend"][-1]
            dep_ev["object"]["status"]["conditions"][0]["lastTransitionTime"] = ts(ev["install"]["cmd"]["t_end"] + 2.0)
            self.assert_only_fails(ev, "install-wait-observes-readiness", "after helm exited")

    def test_install_rollout_complete_after_deployed_secret_rv_fails(self) -> None:
        """Helm wrote status=deployed BEFORE the frontend Deployment rolled out (server rv order)."""
        for slot in mod.HELM_SLOTS:
            ev = good_evidence(slot)
            events = ev["install"]["rollout"]["events"]
            sec_ev = [e for e in events if e["kind"] == "secrets"][-1]
            dep_ev = [e for e in events if e["kind"] == "deployments" and e["object"]["metadata"].get("name") == f"{REL}-frontend"][-1]
            # Swap their resourceVersions so deployed secret commits before frontend Deployment is ready.
            dep_ev["rv"], sec_ev["rv"] = str(int(sec_ev["rv"]) + 1), dep_ev["rv"]
            self.assert_only_fails(ev, "install-wait-observes-readiness", "--wait returned early")

    def test_install_rollout_observed_after_client_clock_tolerance_fails(self) -> None:
        ev = good_evidence("4")
        events = ev["install"]["rollout"]["events"]
        dep_ev = [e for e in events if e["kind"] == "deployments" and e["object"]["metadata"].get("name") == f"{REL}-frontend"][-1]
        dep_ev["t_mono"] = ev["install"]["cmd"]["m_end"] + mod.WATCH_DELIVERY_TOLERANCE_S + 0.5
        self.assert_only_fails(ev, "install-wait-observes-readiness", "after helm exited (tolerance")

    def test_upgrade_returns_while_revision_1_still_current_fails(self) -> None:
        """Reviewer's exact mutation: revision 1 is still current at `upgrade --wait` exit."""
        for slot in mod.HELM_SLOTS:
            ev = good_evidence(slot)
            events = ev["upgrade"]["rollout"]["events"]
            # Remove the Deployment MODIFIED events that complete revision 2 (settled snapshot still looks healthy).
            ev["upgrade"]["rollout"]["events"] = [
                e for e in events if not (e["kind"] == "deployments" and (e["object"]["metadata"].get("annotations") or {}).get(mod.REVISION_ANNOTATION) == "2")
            ]
            self.assert_only_fails(ev, "upgrade-wait-observes-readiness", "was not rolled out when the watch stopped")

    def test_upgrade_deployed_rv_before_revision_2_ready_fails(self) -> None:
        ev = good_evidence("4")
        events = ev["upgrade"]["rollout"]["events"]
        sec_ev = [e for e in events if e["kind"] == "secrets"][-1]
        dep_ev = [e for e in events if e["kind"] == "deployments" and e["object"]["metadata"].get("name") == f"{REL}-backend"][-1]
        dep_ev["rv"], sec_ev["rv"] = str(int(sec_ev["rv"]) + 1), dep_ev["rv"]
        self.assert_only_fails(ev, "upgrade-wait-observes-readiness", "--wait returned early")

    def test_rollback_returning_immediately_fails(self) -> None:
        """Reviewer's exact mutation: rollback returns immediately before revision 3 rolls out."""
        for slot in mod.HELM_SLOTS:
            ev = good_evidence(slot)
            ev["rollback"]["cmd"]["duration_s"] = 0.2
            ev["rollback"]["cmd"]["m_end"] = ev["rollback"]["cmd"]["m_start"] + 0.2
            ev["rollback"]["cmd"]["t_end"] = ev["rollback"]["cmd"]["t_start"] + 0.2
            # Rollout finishes at +5.5s (after helm exited), even though `settled` later shows revision 3 healthy.
            self.assert_only_fails(ev, "rollback-wait-observes-readiness", "before the chart's readiness delay")

    def test_rollback_deployed_before_rollout_complete_fails(self) -> None:
        ev = good_evidence("3")
        events = ev["rollback"]["rollout"]["events"]
        sec_ev = [e for e in events if e["kind"] == "secrets"][-1]
        dep_ev = [e for e in events if e["kind"] == "deployments" and e["object"]["metadata"].get("name") == f"{REL}-frontend"][-1]
        dep_ev["rv"], sec_ev["rv"] = str(int(sec_ev["rv"]) + 1), dep_ev["rv"]
        self.assert_only_fails(ev, "rollback-wait-observes-readiness", "--wait returned early")

    def test_requested_rollout_gaps_checks_generation_hash_and_counts(self) -> None:
        """Every required rollout identity field is checked in `requested_rollout_gaps`."""
        for mutate, needle in (
            (lambda d, r, p: d["status"].update(observedGeneration=0), "observedGeneration=0 is behind"),
            (lambda d, r, p: d["metadata"]["annotations"].update({mod.REVISION_ANNOTATION: "1"}), "want '2'"),
            (lambda d, r, p: d["status"].update(updatedReplicas=0), "updatedReplicas=0"),
            (lambda d, r, p: d["status"].update(readyReplicas=0), "readyReplicas=0"),
            (lambda d, r, p: d["status"].update(availableReplicas=0), "availableReplicas=0"),
            (lambda d, r, p: d["status"]["conditions"][0].update(status="False"), "condition Available is 'False'"),
            (lambda d, r, p: r["metadata"]["labels"].pop("pod-template-hash"), "no pod-template-hash"),
            (lambda d, r, p: r["status"].update(availableReplicas=0), "availableReplicas=0, want 1"),
            (lambda d, r, p: p["status"]["conditions"][0].update(status="False"), "0 Ready pods, want 1"),
        ):
            ev = good_evidence("4")
            events = ev["upgrade"]["rollout"]["events"]
            dep_ev = [e for e in events if e["kind"] == "deployments" and e["object"]["metadata"].get("name") == f"{REL}-backend"][-1]["object"]
            rs_ev = [e for e in events if e["kind"] == "replicasets" and str(e["object"]["metadata"].get("name") or "").startswith(f"{REL}-backend-")][-1]["object"]
            pod_ev = [e for e in events if e["kind"] == "pods" and str(e["object"]["metadata"].get("name") or "").startswith(f"{REL}-backend-")][-1]["object"]
            mutate(dep_ev, rs_ev, pod_ev)
            self.assert_only_fails(ev, "upgrade-wait-observes-readiness", needle)

    def test_watch_opened_late_or_no_waiting_state_or_rv_backwards(self) -> None:
        ev = good_evidence("3")
        ev["install"]["rollout"]["streams"]["deployments"]["opened_mono"] = ev["install"]["cmd"]["m_start"] + 0.1
        self.assert_only_fails(ev, "install-wait-observes-readiness", "stream was not open before the command started")

        # No incomplete state after requested template applied (nothing to wait for).
        ev = good_evidence("4")
        ev["install"]["rollout"]["events"] = [
            e for e in ev["install"]["rollout"]["events"] if not (e["kind"] == "deployments" and e["type"] == "ADDED")
        ]
        self.assert_only_fails(ev, "install-wait-observes-readiness", "nothing to wait for")

        # Equal resourceVersion between rollout ready and secret deployed proves nothing.
        ev = good_evidence("4")
        events = ev["install"]["rollout"]["events"]
        sec_ev = [e for e in events if e["kind"] == "secrets"][-1]
        dep_ev = [e for e in events if e["kind"] == "deployments" and e["object"]["metadata"].get("name") == f"{REL}-frontend"][-1]
        sec_ev["rv"] = dep_ev["rv"]
        self.assert_only_fails(ev, "install-wait-observes-readiness", "--wait returned early")

    def test_install_at_return_independent_checks(self) -> None:
        ev = good_evidence("3")
        ev["install"]["at_return"] = world("3", available=False, secrets=[release_secret(1, "deployed")])
        self.assert_only_fails(ev, "install-wait-observes-readiness", "condition Available is 'False'")

        ev = good_evidence("3")
        for p in ev["install"]["at_return"]["objects"]["pods"]:
            p["status"]["conditions"][0]["lastTransitionTime"] = p["metadata"]["creationTimestamp"]
        self.assert_only_fails(ev, "install-wait-observes-readiness", "readiness took no measurable time")

        ev = good_evidence("3")
        ev["install"]["cmd"]["argv"].remove("--wait")
        self.assert_only_fails(ev, "install-wait-observes-readiness", "did not pass --wait")

        ev = good_evidence("3")
        ev["install"]["cmd"]["rc"] = 1
        self.assertIn("install-wait-observes-readiness", failed(ev))


class TestWaitTimeoutFinding2(EvidenceCase):
    """Finding 2 (P1): impossible-readiness control requires running containers,
    failing backend readiness probe events, and both Deployments unavailable."""

    CHECK = "wait-fails-with-timeout"

    def test_no_pods_or_replicasets_at_timeout_fails(self) -> None:
        """Reviewer's exact mutation: removing all Pods and ReplicaSets must fail."""
        for mode in (mod.MODE_REAL, mod.MODE_FAKE):
            ev = good_evidence("4", mode)
            ev["wait_timeout"]["at_return"]["objects"]["pods"] = []
            ev["wait_timeout"]["at_return"]["objects"]["replicasets"] = []
            self.assert_only_fails(ev, self.CHECK, "had 0 pods at the timeout")

    def test_backend_available_while_frontend_unavailable_fails(self) -> None:
        """Reviewer's exact mutation: backend Available despite backend.serve=false must fail."""
        ev = good_evidence("3", mod.MODE_REAL)
        backend_dep = mod.by_name(ev["wait_timeout"]["at_return"]["objects"]["deployments"])[f"{mod.WAIT_RELEASE}-backend"]
        backend_dep["status"]["availableReplicas"] = 1
        backend_dep["status"]["readyReplicas"] = 1
        backend_dep["status"]["conditions"][0]["status"] = "True"
        self.assert_only_fails(ev, self.CHECK, "was Available at the timeout")

    def test_containers_not_running_in_real_mode_fails(self) -> None:
        """Scheduling or image-start failure cannot stand in for a failing readiness probe."""
        for tier in ("backend", "frontend"):
            ev = good_evidence("4", mod.MODE_REAL)
            p = [x for x in ev["wait_timeout"]["at_return"]["objects"]["pods"] if f"-{tier}-" in x["metadata"]["name"]][0]
            p["status"]["phase"] = "Pending"
            p["status"]["containerStatuses"] = [{"name": "c", "ready": False, "state": {"waiting": {"reason": "ImagePullBackOff"}}}]
            self.assert_only_fails(ev, self.CHECK, "had no running container at the timeout")

    def test_missing_probe_failure_event_in_real_mode_fails(self) -> None:
        ev = good_evidence("3", mod.MODE_REAL)
        ev["wait_timeout"]["events"]["json"]["items"] = []
        self.assert_only_fails(ev, self.CHECK, "no `Unhealthy` (Readiness probe failed) event")

        ev = good_evidence("4", mod.MODE_REAL)
        ev["wait_timeout"]["events"] = cmd("kubectl", "get", "events", rc=1, stderr="server error")
        self.assert_only_fails(ev, self.CHECK, "kubectl get events failed")

    def test_fake_mode_scheduled_pod_or_wrong_variant_fails(self) -> None:
        ev = good_evidence("3", mod.MODE_FAKE)
        ev["wait_timeout"]["at_return"]["objects"]["pods"][0]["spec"]["nodeName"] = mod.NODE_NAME
        self.assert_only_fails(ev, self.CHECK, "was scheduled although its nodeSelector")

        ev = good_evidence("3", mod.MODE_REAL)
        ev["wait_timeout"]["variant"] = mod.WAIT_VARIANT_FAKE
        self.assert_only_fails(ev, self.CHECK, "ran variant 'unschedulable'")

    def test_basic_timeout_controls(self) -> None:
        ev = good_evidence("3")
        ev["wait_timeout"]["cmd"].update(rc=0, stderr="")
        self.assert_only_fails(ev, self.CHECK, "succeeded although readiness is impossible")
        ev = good_evidence("4")
        ev["wait_timeout"]["cmd"]["stderr"] = "Error: INSTALLATION FAILED: something else\n"
        self.assert_only_fails(ev, self.CHECK, "did not report the timeout")
        ev = good_evidence("4")
        ev["wait_timeout"]["cmd"]["duration_s"] = 3.0
        self.assert_only_fails(ev, self.CHECK, "before its --timeout of 20s")
        ev = good_evidence("3")
        ev["wait_timeout"]["cmd"].update(rc=None, timed_out=True)
        self.assert_only_fails(ev, self.CHECK, "hung past its own --timeout")
        ev = good_evidence("3")
        ev["wait_timeout"]["final"] = world("3", release=mod.WAIT_RELEASE, available=False)
        self.assert_only_fails(ev, self.CHECK, "left objects behind")


class TestFailedCommandsFinding3(EvidenceCase):
    """Finding 3 (P0): no failed or empty command may ever satisfy a check."""

    def test_failed_manifest_revision_2_fails_rollback(self) -> None:
        """Reviewer's exact mutation: `helm get manifest --revision 2` exits 1 with empty stdout."""
        for slot in mod.HELM_SLOTS:
            ev = good_evidence(slot)
            ev["rollback"]["manifest_2"] = cmd("helm", "get", "manifest", rc=1, stdout="", stderr="Error: release: not found\n")
            self.assert_only_fails(ev, "rollback-restores-revision-1", "helm get manifest --revision 2 failed")

    def test_empty_or_unmodified_manifest_revisions_fail(self) -> None:
        for rev in (1, 2, 3):
            ev = good_evidence("3")
            ev["rollback"][f"manifest_{rev}"]["stdout"] = ""
            self.assert_only_fails(ev, "rollback-restores-revision-1", f"revision {rev} returned no chart manifest")

        ev = good_evidence("4")
        ev["rollback"]["manifest_2"]["stdout"] = MANIFEST_V1
        self.assert_only_fails(ev, "rollback-restores-revision-1", "revision 2's manifest has ConfigMap message ['v1'], want ['v2']")

        ev = good_evidence("3")
        ev["rollback"]["manifest_3"]["stdout"] = MANIFEST_V2
        self.assert_only_fails(ev, "rollback-restores-revision-1", "revision 3's manifest has ConfigMap message ['v2'], want ['v1']")

    def test_audited_failed_commands_cannot_satisfy_other_checks(self) -> None:
        # 1. `helm status` failing for an unrelated reason (not "release: not found") after purge / plain uninstall.
        ev = good_evidence("3")
        ev["uninstall"]["purge"]["status"] = cmd("helm", "status", rc=1, stderr="Error: Kubernetes cluster unreachable\n")
        self.assert_only_fails(ev, "uninstall-leaves-no-orphans", "does not say the release is gone")

        ev = good_evidence("4")
        ev["plain_uninstall"]["status"] = cmd("helm", "status", rc=1, stderr="Error: Kubernetes cluster unreachable\n")
        self.assert_only_fails(ev, "plain-uninstall-leaves-no-orphans", "does not say the release is gone")

        # 2. Failed `helm list` / `helm list --uninstalled` (rc=1, even with empty json=[]) after purge / plain uninstall.
        for key in ("list", "list_uninstalled"):
            ev = good_evidence("3")
            ev["uninstall"]["purge"][key] = cmd("helm", "list", rc=1, stderr="apiserver down", js=[])
            self.assert_only_fails(ev, "uninstall-leaves-no-orphans", f"helm {key} after the purge failed")

            ev = good_evidence("4")
            ev["plain_uninstall"][key] = cmd("helm", "list", rc=1, stderr="apiserver down", js=[])
            self.assert_only_fails(ev, "plain-uninstall-leaves-no-orphans", f"helm {key} after uninstall failed")

        # 3. Failed or empty `history_before` cannot make `--keep-history` expect 0 kept Secrets.
        ev = good_evidence("3")
        ev["uninstall"]["history_before"] = cmd("helm", "history", rc=1, js=[])
        self.assert_only_fails(ev, "uninstall-leaves-no-orphans", "helm history before uninstall failed")
        ev = good_evidence("3")
        ev["uninstall"]["history_before"] = cmd("helm", "history", rc=0, js=[])
        ev["uninstall"]["keep_history"]["final"]["objects"]["secrets"] = []
        self.assert_only_fails(ev, "uninstall-leaves-no-orphans", "want at least 3")

        # 4. Failed JSON queries (rc=1 even if stale json present) in every other check.
        for path, check_id, needle in (
            (("release_secret", "helm_list"), "release-secret-stored-and-listed", "helm list failed"),
            (("release_secret", "helm_status"), "release-secret-stored-and-listed", "helm status failed"),
            (("release_secret", "helm_history"), "release-secret-stored-and-listed", "helm history failed"),
            (("upgrade", "history"), "upgrade-rolls-deployments", "helm history after upgrade failed"),
            (("upgrade", "status"), "upgrade-rolls-deployments", "helm status after upgrade failed"),
            (("rollback", "history"), "rollback-restores-revision-1", "helm history after rollback failed"),
            (("conflict", "history"), "ssa-conflict-like-upstream", "helm history after the conflict failed"),
            (("uninstall", "keep_history", "status"), "uninstall-leaves-no-orphans", "helm status after --keep-history failed"),
            (("plain_uninstall", "status_before"), "plain-uninstall-leaves-no-orphans", "helm status before uninstall failed"),
            (("wait_timeout", "status"), "wait-fails-with-timeout", "helm status after the timeout failed"),
        ):
            ev = good_evidence("4")
            cur: Any = ev
            for k in path[:-1]:
                cur = cur[k]
            cur[path[-1]]["rc"] = 1
            self.assert_only_fails(ev, check_id, needle)


class TestPlainUninstallFinding4(EvidenceCase):
    """Finding 4 (P1): plain `helm uninstall --wait` of a deployed, healthy release."""

    CHECK = "plain-uninstall-leaves-no-orphans"

    def test_vacuous_before_snapshot_fails(self) -> None:
        ev = good_evidence("3")
        ev["plain_uninstall"]["before"]["objects"]["pods"] = []
        self.assert_only_fails(ev, self.CHECK, "has no Ready pods owned through its ReplicaSet")

        ev = good_evidence("4")
        ev["plain_uninstall"]["before"]["objects"]["replicasets"] = []
        self.assert_only_fails(ev, self.CHECK, "owns no ReplicaSet")

        ev = good_evidence("3")
        ev["plain_uninstall"]["before"]["objects"]["secrets"][-1]["metadata"]["labels"]["status"] = "failed"
        self.assert_only_fails(ev, self.CHECK, "not deployed at revision 1")

    def test_keep_history_flag_on_plain_uninstall_fails(self) -> None:
        ev = good_evidence("4")
        ev["plain_uninstall"]["cmd"]["argv"].append("--keep-history")
        self.assert_only_fails(ev, self.CHECK, "not a plain `uninstall --wait`")

    def test_leftover_objects_or_release_secret_after_plain_uninstall_fails(self) -> None:
        for kind, leftover, needle in (
            ("pods", pod(f"{mod.PLAIN_RELEASE}-backend", HASH_V1, T0, T0 + 6), f"pods/{mod.PLAIN_RELEASE}-backend-{HASH_V1}-abcde"),
            ("replicasets", replicaset(f"{mod.PLAIN_RELEASE}-frontend", HASH_V1, 0), f"replicasets/{mod.PLAIN_RELEASE}-frontend-{HASH_V1}"),
            ("configmaps", {"metadata": {"name": f"{mod.PLAIN_RELEASE}-config"}}, f"configmaps/{mod.PLAIN_RELEASE}-config"),
            ("secrets", release_secret(1, "deployed", name=mod.PLAIN_RELEASE), f"secrets/sh.helm.release.v1.{mod.PLAIN_RELEASE}.v1"),
        ):
            ev = good_evidence("3")
            ev["plain_uninstall"]["final"]["objects"][kind].append(copy.deepcopy(leftover))
            self.assert_only_fails(ev, self.CHECK, needle)

        ev = good_evidence("4")
        ev["plain_uninstall"]["kubectl_owner_helm"]["json"]["items"].append(release_secret(1, "deployed", name=mod.PLAIN_RELEASE))
        self.assert_only_fails(ev, self.CHECK, "still listed")


class TestCrossPodFinding5(EvidenceCase):
    """Finding 5 (P1): frontend fetch must connect to the backend Service
    `spec.clusterIP` using the absolute Service DNS name (trailing dot)."""

    CHECK = "cross-pod-service-traffic"

    def test_direct_pod_ip_connection_fails(self) -> None:
        """Reviewer's exact mutation: DNS answers with the backend Pod IP instead of ClusterIP."""
        for slot in mod.HELM_SLOTS:
            ev = good_evidence(slot)
            ev["cross_pod"]["observed"]["install"]["body"] = backend_probe_text(payload="v1", ip=POD_IP_BACKEND)
            got = failed(ev)
            self.assertEqual(sorted(got), [self.CHECK], got)
            joined = " | ".join(got[self.CHECK])
            self.assertIn(f"not to the backend Service ClusterIP {BACKEND_CLUSTER_IP}:{BACKEND_PORT}", joined)
            self.assertIn(f"backend pod IP {POD_IP_BACKEND} directly", joined)

    def test_relative_dns_name_without_trailing_dot_fails(self) -> None:
        ev = good_evidence("4")
        rel_host = BACKEND_HOST.rstrip(".")
        ev["cross_pod"]["observed"]["upgrade"]["body"] = backend_probe_text(payload="v2", host=rel_host)
        self.assert_only_fails(ev, self.CHECK, "want the absolute Service name")

    def test_missing_connect_record_or_wrong_port_or_mismatched_snapshot_ip_fails(self) -> None:
        ev = good_evidence("3")
        ev["cross_pod"]["observed"]["install"]["body"] = "===CONNECT===\nwget: failed\n===PAYLOAD===\nv1\n"
        self.assert_only_fails(ev, self.CHECK, "did not record the address its fetch connected to")

        ev = good_evidence("3")
        ev["cross_pod"]["observed"]["install"]["body"] = "v1"
        self.assert_only_fails(ev, self.CHECK, "valid atomic probe record")

        ev = good_evidence("3")
        ev["cross_pod"]["observed"]["rollback"]["body"] = backend_probe_text(payload="v1", port=9090)
        self.assert_only_fails(ev, self.CHECK, f"connected to {BACKEND_CLUSTER_IP}:9090")

        ev = good_evidence("4")
        ev["cross_pod"]["observed"]["install"]["backend_service"]["cluster_ip"] = "10.96.0.99"
        ev["cross_pod"]["observed"]["install"]["body"] = backend_probe_text(payload="v1", ip="10.96.0.99")
        self.assert_only_fails(ev, self.CHECK, "differs from snapshot spec.clusterIP")

        ev = good_evidence("3")
        ev["cross_pod"]["observed"]["upgrade"]["body"] = backend_probe_text(payload="v1")
        self.assert_only_fails(ev, self.CHECK, "upgrade: frontend served")

        ev = good_evidence("4")
        ev["cross_pod"]["observed"]["rollback"]["backend_endpoint_ready"] = False
        self.assert_only_fails(ev, self.CHECK, "no ready EndpointSlice endpoint")

    def test_parse_wget_connect_formats(self) -> None:
        self.assertEqual(
            mod.parse_wget_connect(wget_connect_text()),
            {"host": f"{BACKEND_HOST}:{BACKEND_PORT}", "ip": BACKEND_CLUSTER_IP, "port": BACKEND_PORT},
        )
        # Host without :port and multi-line output where last Connecting line wins.
        multi = (
            "Connecting to old.svc.cluster.local. (10.96.0.1:80)\n"
            f"Connecting to {BACKEND_HOST} ({BACKEND_CLUSTER_IP}:8080)\r\n"
        )
        self.assertEqual(
            mod.parse_wget_connect(multi),
            {"host": BACKEND_HOST, "ip": BACKEND_CLUSTER_IP, "port": 8080},
        )
        self.assertIsNone(mod.parse_wget_connect("wget: bad address"))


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
    """EC3: anything left behind after keep-history / purge uninstall must fail."""

    CHECK = "uninstall-leaves-no-orphans"

    def test_leftover_objects_after_uninstall(self) -> None:
        for kind, leftover, needle in (
            ("pods", pod(f"{REL}-backend", HASH_V1, T0, T0 + 6), f"pods/demo-backend-{HASH_V1}-abcde"),
            ("replicasets", replicaset(f"{REL}-frontend", HASH_V2, 0), f"replicasets/demo-frontend-{HASH_V2}"),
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
        stuck = pod(f"{REL}-frontend", HASH_V1, T0, T0 + 6)
        stuck["metadata"]["deletionTimestamp"] = ts(T0 + 60)
        ev["uninstall"]["purge"]["final"]["objects"]["pods"].append(stuck)
        self.assert_only_fails(ev, self.CHECK, f"pods/demo-frontend-{HASH_V1}-abcde (terminating)")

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
        self.assert_only_fails(ev, self.CHECK, "nothing to garbage-collect")
        ev = good_evidence("3")
        ev["uninstall"]["purge"]["status"].update(rc=0, stderr="")
        self.assert_only_fails(ev, self.CHECK, "does not say the release is gone")


class TestUpgradeRollbackNegativeControls(EvidenceCase):
    def test_upgrade_must_roll_and_scale_down(self) -> None:
        check = "upgrade-rolls-deployments"
        ev = good_evidence("3")
        old = [rs for rs in ev["upgrade"]["settled"]["objects"]["replicasets"] if rs["metadata"]["name"].endswith(HASH_V1)]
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


class TestClusterDnsFinding6(unittest.TestCase):
    """Finding 6 (P1): CoreDNS setup uses pinned kubectl, refuses pre-existing
    objects, and verifies Deployment image digest and Service identity."""

    IMAGE = mod.cds.DEFAULT_COREDNS_IMAGE
    CLUSTER_DNS = mod.cds.DEFAULT_CLUSTER_DNS
    DOMAIN = mod.cds.DEFAULT_CLUSTER_DOMAIN
    DIGEST = "sha256:" + "ab" * 32

    def good_dns_state(self) -> tuple[dict[str, str], dict[str, Any]]:
        fixtures = mod.coredns_fixture_list(self.IMAGE, self.CLUSTER_DNS, self.DOMAIN)
        created = {mod.fixture_key(o): f"uid-{i}" for i, o in enumerate(fixtures["items"])}
        dep = copy.deepcopy([o for o in fixtures["items"] if o["kind"] == "Deployment"][0])
        dep["metadata"].update(uid=created["Deployment/kube-system/coredns"], generation=1)
        dep["status"] = {
            "observedGeneration": 1,
            "replicas": 1,
            "updatedReplicas": 1,
            "readyReplicas": 1,
            "availableReplicas": 1,
            "conditions": [{"type": "Available", "status": "True"}],
        }
        svc = copy.deepcopy([o for o in fixtures["items"] if o["kind"] == "Service"][0])
        svc["metadata"]["uid"] = created["Service/kube-system/kube-dns"]
        rs = {
            "metadata": {
                "name": "coredns-abc123",
                "uid": "uid-rs-coredns",
                "ownerReferences": [{"kind": "Deployment", "name": "coredns", "uid": dep["metadata"]["uid"]}],
            },
            "spec": {"replicas": 1},
            "status": {"replicas": 1, "readyReplicas": 1, "availableReplicas": 1},
        }
        p = {
            "metadata": {
                "name": "coredns-abc123-xyz",
                "uid": "uid-pod-coredns",
                "labels": dict(mod.KUBE_DNS_SELECTOR),
                "ownerReferences": [{"kind": "ReplicaSet", "name": "coredns-abc123", "uid": "uid-rs-coredns"}],
            },
            "spec": {"containers": [{"name": "coredns", "image": self.IMAGE}]},
            "status": {
                "phase": "Running",
                "podIP": "10.244.0.2",
                "conditions": [{"type": "Ready", "status": "True"}],
                "containerStatuses": [
                    {
                        "name": "coredns",
                        "image": self.IMAGE,
                        "imageID": f"{mod.cds.COREDNS_REPO}@{self.DIGEST}",
                        "ready": True,
                        "state": {"running": {"startedAt": ts(T0)}},
                    }
                ],
            },
        }
        es = {
            "metadata": {
                "name": "kube-dns-1",
                "labels": {"kubernetes.io/service-name": "kube-dns"},
                "ownerReferences": [{"kind": "Service", "name": "kube-dns", "uid": svc["metadata"]["uid"]}],
            },
            "endpoints": [{"addresses": ["10.244.0.2"], "conditions": {"ready": True}}],
        }
        return created, {"deployment": dep, "service": svc, "replicasets": [rs], "pods": [p], "endpointslices": [es]}

    def test_setup_cluster_dns_uses_kubectl_create_and_verifies_identity(self) -> None:
        created, state = self.good_dns_state()
        calls: list[tuple[str, list[str]]] = []

        class Rec:
            def run(self, step: str, tool: str, args: list[str], timeout: float = 60.0, parse_json: bool = False) -> dict[str, Any]:
                calls.append((tool, list(args)))
                if step == "cluster-dns/preexisting":
                    return cmd(tool, *args, stdout="")
                if step == "cluster-dns/create":
                    items = []
                    for o in mod.coredns_fixture_list(TestClusterDnsFinding6.IMAGE, TestClusterDnsFinding6.CLUSTER_DNS, TestClusterDnsFinding6.DOMAIN)["items"]:
                        o = copy.deepcopy(o)
                        o["metadata"]["uid"] = created[mod.fixture_key(o)]
                        items.append(o)
                    return cmd(tool, *args, stdout=json.dumps({"apiVersion": "v1", "kind": "List", "items": items}))
                return cmd(tool, *args)

        class Kube:
            def get(self, path: str, timeout: float = 15.0) -> tuple[int, Any]:
                if path.endswith("/deployments/coredns"):
                    return 200, state["deployment"]
                if path.endswith("/services/kube-dns"):
                    return 200, state["service"]
                if path.endswith("/replicasets"):
                    return 200, {"items": state["replicasets"]}
                if path.endswith("/pods"):
                    return 200, {"items": state["pods"]}
                if path.endswith("/endpointslices"):
                    return 200, {"items": state["endpointslices"]}
                return 404, {}

        with tempfile.TemporaryDirectory() as td:
            info = mod.setup_cluster_dns(Rec(), Kube(), pathlib.Path(td), self.IMAGE, self.CLUSTER_DNS, self.DOMAIN, True, 1.0)
        self.assertEqual([c[0] for c in calls], ["kubectl", "kubectl"])
        self.assertEqual(calls[0][1][:2], ["get", "-f"])
        self.assertIn("--ignore-not-found", calls[0][1])
        self.assertEqual(calls[1][1][:2], ["create", "-f"])
        self.assertIn("-o", calls[1][1])
        self.assertIn("json", calls[1][1])
        self.assertEqual(info["applied_with"], "kubectl create -f")
        self.assertEqual(info["service_cluster_ip"], self.CLUSTER_DNS)

    def test_setup_cluster_dns_refuses_preexisting_object(self) -> None:
        calls: list[str] = []

        class Rec:
            def run(self, step: str, tool: str, args: list[str], timeout: float = 60.0, parse_json: bool = False) -> dict[str, Any]:
                calls.append(step)
                if step == "cluster-dns/preexisting":
                    existing = {"kind": "Deployment", "metadata": {"namespace": "kube-system", "name": "coredns", "uid": "foreign"}}
                    return cmd(tool, *args, stdout=json.dumps(existing))
                return cmd(tool, *args)

        with tempfile.TemporaryDirectory() as td:
            with self.assertRaisesRegex(mod.VerificationError, "unexpected pre-existing cluster DNS"):
                mod.setup_cluster_dns(Rec(), object(), pathlib.Path(td), self.IMAGE, self.CLUSTER_DNS, self.DOMAIN, True, 1.0)
        self.assertEqual(calls, ["cluster-dns/preexisting"])

    def test_setup_cluster_dns_fails_on_kubectl_create_conflict(self) -> None:
        class Rec:
            def run(self, step: str, tool: str, args: list[str], timeout: float = 60.0, parse_json: bool = False) -> dict[str, Any]:
                if step == "cluster-dns/preexisting":
                    return cmd(tool, *args, stdout="")
                if step == "cluster-dns/create":
                    return cmd(tool, *args, rc=1, stderr='Error from server (AlreadyExists): deployments.apps "coredns" already exists')
                return cmd(tool, *args)

        with tempfile.TemporaryDirectory() as td:
            with self.assertRaisesRegex(mod.VerificationError, "kubectl create of the CoreDNS fixtures failed"):
                mod.setup_cluster_dns(Rec(), object(), pathlib.Path(td), self.IMAGE, self.CLUSTER_DNS, self.DOMAIN, True, 1.0)

    def test_cluster_dns_gaps_catches_spoofed_deployment_service_image_or_endpoints(self) -> None:
        created, base = self.good_dns_state()
        self.assertEqual(mod.cluster_dns_gaps(base, created, self.IMAGE, self.CLUSTER_DNS, True), [])

        cases: list[tuple[Any, str]] = [
            (lambda s: s["deployment"]["metadata"].update(uid="foreign-uid"), "not the object this run created"),
            (lambda s: s["deployment"]["spec"]["template"]["spec"]["containers"][0].update(image="evil/dns:1"), "want only"),
            (lambda s: s["service"]["metadata"].update(uid="foreign-svc"), "Service kube-system/kube-dns is not the object"),
            (lambda s: s["service"]["spec"].update(clusterIP="10.96.0.99"), "has clusterIP '10.96.0.99'"),
            (lambda s: s["service"]["spec"].update(selector={"app": "rogue"}), "selects {'app': 'rogue'}"),
            (lambda s: s["pods"].append({"metadata": {"name": "rogue-dns", "uid": "uid-rogue", "labels": dict(mod.KUBE_DNS_SELECTOR)}}), "rogue-dns"),
            (lambda s: s["pods"][0]["status"]["containerStatuses"][0].update(image="registry.k8s.io/coredns/coredns:v1.13.1"), "not the pinned digest"),
            (lambda s: s["pods"][0]["status"]["containerStatuses"][0].update(imageID="docker.io/evil/dns@sha256:" + "00" * 32), "not a digest of"),
            (lambda s: s["endpointslices"][0]["metadata"].update(ownerReferences=[]), "not owned by the Service"),
            (lambda s: s["endpointslices"][0]["endpoints"][0].update(addresses=["10.244.0.99"]), "not exactly the CoreDNS pods"),
        ]
        for mutate, needle in cases:
            st = copy.deepcopy(base)
            mutate(st)
            gaps = mod.cluster_dns_gaps(st, created, self.IMAGE, self.CLUSTER_DNS, True)
            self.assertTrue(gaps, needle)
            self.assertIn(needle, " | ".join(gaps))


class TestNodeAcquisitionFinding7(unittest.TestCase):
    """Finding 7 (P0): trusted parent validation, exclusive acquisition, cleanup
    strictly limited to acquired paths, caller-supplied base dir preserved."""

    def test_untrusted_reasons_checks_every_ancestor(self) -> None:
        me = frozenset({0, os.geteuid()})
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            os.chmod(root, 0o755)
            good = root / "a" / "b"
            good.mkdir(parents=True)
            os.chmod(root / "a", 0o755)
            os.chmod(good, 0o755)
            self.assertEqual(mod.untrusted_reasons(str(good), me, anchor=str(root)), [])

            # Symlink ancestor rejected.
            link = root / "link"
            link.symlink_to(root / "a")
            reasons = mod.untrusted_reasons(str(link / "b"), me, anchor=str(root))
            self.assertTrue(any("symbolic link" in r for r in reasons), reasons)

            # Group/world-writable ancestor rejected (not root-owned sticky).
            ww = root / "world"
            ww.mkdir()
            os.chmod(ww, 0o777)
            child = ww / "child"
            child.mkdir()
            os.chmod(child, 0o755)
            reasons = mod.untrusted_reasons(str(child), me, anchor=str(root))
            self.assertTrue(any("group/world-writable" in r for r in reasons), reasons)

            # Foreign uid rejected.
            reasons = mod.untrusted_reasons(str(good), frozenset({999999}), anchor=str(root))
            self.assertTrue(any("owned by uid" in r for r in reasons), reasons)

    def test_refused_startup_never_touches_stale_pid_directories(self) -> None:
        """Refused startup (foreign nft table) leaves stale PID dirs completely untouched."""
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            os.chmod(root, 0o755)
            run_parent = root / "run"
            cg_root = root / "cgroup"
            work_base = root / "work"
            bin_dir = root / "bin"
            for d in (run_parent, cg_root, work_base, bin_dir):
                d.mkdir(mode=0o755)
                os.chmod(d, 0o755)
            for b in mod.cds.REQUIRED_BINS:
                (bin_dir / b).write_text("", encoding="utf-8")
            ip_fwd = root / "ip_forward"
            ip_fwd.write_text("0\n", encoding="utf-8")
            mountinfo = root / "mountinfo"
            mountinfo.write_text("", encoding="utf-8")

            # Pre-existing stale directories matching current PID (reused-PID scenario) AND prefix.
            stale_rt = run_parent / f"rk-helm-rt-{os.getpid()}"
            stale_cg = cg_root / f"rk-helm-{os.getpid()}"
            stale_run = work_base / f"{mod.RUN_DIR_PREFIX}stale"
            for d in (stale_rt, stale_cg, stale_run):
                d.mkdir()
                (d / "keep.txt").write_text("foreign", encoding="utf-8")

            args = mod.parse_args(["--node-local", "--bin-dir", str(bin_dir), "--work-dir", str(work_base)])
            uids = frozenset({0, os.geteuid()})
            node = mod.Node(str(run_parent), str(cg_root), str(ip_fwd), str(mountinfo), anchor=str(root), note_dir=str(run_parent), lock_uids=uids)
            run = mod.LocalRun(args, node, trusted_uids=uids)
            run_dir = run.acquire()
            cluster = run.make_cluster()
            with mock.patch.object(os, "geteuid", return_value=0), mock.patch.object(mod.cds, "nft_table_exists", return_value=True):
                with self.assertRaisesRegex(mod.VerificationError, "already exists before this run"):
                    cluster.start()
            failures = mod.run_teardown(run.steps())
            self.assertEqual(failures, [])
            # Only our own exclusive run_dir was removed; stale dirs and caller's work_base remain intact.
            self.assertFalse(run_dir.exists())
            self.assertTrue((stale_rt / "keep.txt").exists())
            self.assertTrue((stale_cg / "keep.txt").exists())
            self.assertTrue((stale_run / "keep.txt").exists())
            self.assertTrue(work_base.exists())
            self.assertEqual(ip_fwd.read_text(encoding="utf-8").strip(), "0")
            self.assertEqual(list(run_parent.glob(f"{mod.RECOVERY_NOTE_PREFIX}*")), [])

    def test_caller_work_dir_preserved_while_default_created_base_is_removed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            os.chmod(root, 0o755)
            note_dir = root / "notes"
            note_dir.mkdir(mode=0o755)
            os.chmod(note_dir, 0o755)
            mountinfo = root / "mountinfo"
            mountinfo.write_text("", encoding="utf-8")
            node = mod.Node(str(note_dir), str(root), str(root / "ip"), str(mountinfo), anchor=str(root), note_dir=str(note_dir))

            # 1. Explicit `--work-dir` created by run: MUST be preserved.
            explicit_base = root / "caller-base"
            args1 = mod.parse_args(["--fake-runtime", "--work-dir", str(explicit_base)])
            run1 = mod.LocalRun(args1, node, trusted_uids=frozenset({0, os.geteuid()}))
            rd1 = run1.acquire()
            self.assertTrue(rd1.is_dir())
            self.assertEqual(mod.run_teardown(run1.steps()), [])
            self.assertFalse(rd1.exists())
            self.assertTrue(explicit_base.is_dir())

            # 2. Default work dir (work_dir_explicit=False) created by run: removed when empty.
            default_base = root / "default-base"
            args2 = mod.parse_args(["--fake-runtime"])
            args2.work_dir = str(default_base)
            args2.work_dir_explicit = False
            run2 = mod.LocalRun(args2, node, trusted_uids=frozenset({0, os.geteuid()}))
            rd2 = run2.acquire()
            self.assertEqual(mod.run_teardown(run2.steps()), [])
            self.assertFalse(rd2.exists())
            self.assertFalse(default_base.exists())

    def test_replaced_dir_or_mount_beneath_is_never_removed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            os.chmod(root, 0o755)
            ledger = mod.Ledger(root, frozenset({0, os.geteuid()}), anchor=str(root))
            d1 = ledger.acquire_dir(root, "rkhc-", 0o700, "runtime dir")
            item1 = ledger.item_for(d1)
            self.assertIsNotNone(item1)
            if item1 is None:
                return

            # Swap directory with a new inode (keep original inode allocated so ext4 cannot reuse it).
            moved = root / "original-dir"
            other = root / "replacement-dir"
            other.mkdir()
            d1.rename(moved)
            other.rename(d1)
            (d1 / "victim").write_text("keep", encoding="utf-8")
            err = mod.remove_acquired_tree(item1, lambda: "")
            self.assertIn("no longer the directory this run created", err or "")
            self.assertTrue((d1 / "victim").exists())

            # Mount left beneath acquired tree: must refuse to rmtree.
            d2 = ledger.acquire_dir(root, "rkhc-", 0o700, "work dir")
            (d2 / "sub").mkdir()
            (d2 / "sub" / "file").write_text("keep", encoding="utf-8")
            item2 = ledger.item_for(d2)
            self.assertIsNotNone(item2)
            fake_mountinfo = f"100 1 0:50 / {d2}/sub rw - tmpfs tmpfs rw\n"
            err2 = mod.remove_acquired_tree(item2, lambda: fake_mountinfo)  # type: ignore[arg-type]
            self.assertIn("mount(s) are left beneath", err2 or "")
            self.assertTrue((d2 / "sub" / "file").exists())
            # Clean up the ledger note cleanly.
            ledger.done(item1)
            ledger.done(item2)
            self.assertIsNone(ledger.finish())


class TestTeardownResilienceFinding8(unittest.TestCase):
    """Finding 8 (P0): broken stderr / signals / partial failures never skip
    remaining teardown steps; restoration is verified; failures fail the run
    and leave a recovery note."""

    def test_closed_stderr_does_not_skip_teardown(self) -> None:
        class BrokenStream:
            def write(self, _s: str) -> int:
                raise BrokenPipeError("ssh pipe closed")

            def flush(self) -> None:
                raise BrokenPipeError("ssh pipe closed")

        ran: list[str] = []
        with mock.patch.object(sys, "stderr", BrokenStream()):
            mod.log("this must not raise")
            failures = mod.run_teardown([("step1", lambda: (ran.append("1"), None)[1]), ("step2", lambda: (ran.append("2"), None)[1])])
        self.assertEqual(failures, [])
        self.assertEqual(ran, ["1", "2"])

    def test_teardown_runs_all_steps_even_after_earlier_failure_or_exception(self) -> None:
        ran: list[str] = []

        def boom() -> str | None:
            ran.append("boom")
            raise RuntimeError("disk gone")

        def fail_step() -> str | None:
            ran.append("fail")
            return "could not undo"

        def ok_step() -> str | None:
            ran.append("ok")
            return None

        failures = mod.run_teardown([("first", boom), ("second", fail_step), ("third", ok_step)])
        self.assertEqual(ran, ["boom", "fail", "ok"])
        self.assertEqual(len(failures), 2)
        self.assertIn("first: RuntimeError: disk gone", failures[0])
        self.assertIn("second: could not undo", failures[1])

    def test_signal_guard_unwinds_once_and_never_interrupts_teardown(self) -> None:
        guard = mod.SignalGuard()
        teardown_ran: list[str] = []

        def body() -> None:
            guard.handle(signal.SIGTERM)

        def teardown() -> None:
            # Second signal arriving during teardown is ignored, not raised.
            guard.handle(signal.SIGHUP)
            guard.handle(signal.SIGTERM)
            teardown_ran.append("complete")

        with self.assertRaises(SystemExit) as ctx:
            mod.run_guarded(body, teardown, guard)
        self.assertEqual(ctx.exception.code, 128 + signal.SIGTERM)
        self.assertEqual(teardown_ran, ["complete"])
        self.assertEqual(guard.ignored, [signal.SIGHUP, signal.SIGTERM])

    def test_signals_deferred_keeps_os_mask_unblocked_and_defers_unwind(self) -> None:
        guard = mod.SignalGuard()
        steps: list[str] = []
        with self.assertRaises(SystemExit) as ctx:
            with mod.signals_deferred(guard):
                blocked = signal.pthread_sigmask(signal.SIG_BLOCK, set())
                for sig in mod.GUARDED_SIGNALS:
                    self.assertNotIn(sig, blocked)
                steps.append("created")
                guard.handle(signal.SIGTERM)
                steps.append("journalled")
        self.assertEqual(ctx.exception.code, 128 + signal.SIGTERM)
        self.assertEqual(steps, ["created", "journalled"])

    def test_failed_ip_forward_restore_fails_run_and_keeps_recovery_note(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            os.chmod(root, 0o755)
            run_parent = root / "run"
            cg_root = root / "cg"
            work_base = root / "work"
            for d in (run_parent, cg_root, work_base):
                d.mkdir(mode=0o755)
                os.chmod(d, 0o755)
            ip_fwd = root / "ip_forward"
            ip_fwd.write_text("0\n", encoding="utf-8")
            mountinfo = root / "mountinfo"
            mountinfo.write_text("", encoding="utf-8")

            args = mod.parse_args(["--node-local", "--bin-dir", str(root), "--work-dir", str(work_base)])
            node = mod.Node(str(run_parent), str(cg_root), str(ip_fwd), str(mountinfo), anchor=str(root), note_dir=str(run_parent))
            run = mod.LocalRun(args, node, trusted_uids=frozenset({0, os.geteuid()}))
            run.acquire()
            cluster = run.make_cluster()
            self.assertIsInstance(cluster, mod.RealCluster)
            if not isinstance(cluster, mod.RealCluster):
                return
            # Simulate acquiring rt_dir, cg_parent, and changing ip_forward 0 -> 1.
            cluster.rt_run_dir = run.ledger.acquire_dir(run_parent, mod.NODE_DIR_PREFIX, 0o700, "runtime socket directory")  # type: ignore[union-attr]
            cluster.cg_parent = run.ledger.acquire_dir(cg_root, mod.NODE_DIR_PREFIX, None, "cgroup", kind="cgroup")  # type: ignore[union-attr]
            cluster.ip_forward_item = run.ledger.add("sysctl", "net.ipv4.ip_forward set to 1 (was 0)", f"echo 0 > {ip_fwd}", previous="0")  # type: ignore[union-attr]
            ip_fwd.write_text("1\n", encoding="utf-8")

            # Make restoring ip_forward fail (read-only file) while other steps still succeed!
            os.chmod(ip_fwd, 0o444)
            try:
                teardown_failures = mod.run_teardown(run.steps())
            finally:
                os.chmod(ip_fwd, 0o644)

            self.assertTrue(any("net.ipv4.ip_forward" in f for f in teardown_failures), teardown_failures)
            # Other teardown steps still ran and cleaned up rt_dir, cg_parent, run_dir.
            self.assertFalse(cluster.rt_run_dir.exists())
            self.assertFalse(cluster.cg_parent.exists())
            self.assertFalse(run.run_dir.exists())  # type: ignore[union-attr]
            # Recovery note was left behind with what & undo command, and reported in teardown dict.
            note_path = pathlib.Path(run.teardown["recovery_note"])
            self.assertTrue(note_path.is_file())
            self.assertEqual(os.stat(note_path).st_mode & 0o777, 0o600)
            note = note_path.read_text(encoding="utf-8")
            self.assertIn("net.ipv4.ip_forward set to 1 (was 0)", note)
            self.assertIn(f"echo 0 > {ip_fwd}", note)
            # Overall verdict MUST be FAIL even if all Helm checks passed.
            good = {s: {"checks": mod.evaluate(good_evidence(s))} for s in mod.HELM_SLOTS}
            self.assertEqual(mod.summarize(good, mod.MODE_REAL, teardown_failures)["status"], "FAIL")

    def test_failed_unmount_leaves_tree_and_records_umount_in_recovery_note(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            os.chmod(root, 0o755)
            note_dir = root / "run"
            work_base = root / "work"
            for d in (note_dir, work_base):
                d.mkdir(mode=0o755)
                os.chmod(d, 0o755)
            mountinfo = root / "mountinfo"
            args = mod.parse_args(["--node-local", "--bin-dir", str(root), "--work-dir", str(work_base)])

            class StubNode(mod.Node):
                def umount(self, mount_point: str) -> subprocess.CompletedProcess[str]:
                    return subprocess.CompletedProcess(["umount", "-l", mount_point], 1, "", "target is busy")

            node = StubNode(str(note_dir), str(root), str(root / "ip"), str(mountinfo), anchor=str(root), note_dir=str(note_dir))
            run = mod.LocalRun(args, node, trusted_uids=frozenset({0, os.geteuid()}))
            run_dir = run.acquire()
            (run_dir / "pod-mnt").mkdir()
            mountinfo.write_text(f"100 1 0:50 / {run_dir}/pod-mnt rw - tmpfs tmpfs rw\n", encoding="utf-8")
            run.make_cluster()
            teardown_failures = mod.run_teardown(run.steps())
            self.assertTrue(any("pod mounts" in f for f in teardown_failures), teardown_failures)
            self.assertTrue(any("work directory" in f for f in teardown_failures), teardown_failures)
            self.assertTrue((run_dir / "pod-mnt").exists())
            note = pathlib.Path(run.teardown["recovery_note"]).read_text(encoding="utf-8")
            self.assertIn(f"umount -l {run_dir}/pod-mnt", note)
            self.assertIn("rm -rf --one-file-system", note)

    def test_ip_forward_silent_readback_mismatch_fails_and_keeps_note(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            os.chmod(root, 0o755)
            note_dir = root / "run"
            work_base = root / "work"
            for d in (note_dir, work_base):
                d.mkdir(mode=0o755)
                os.chmod(d, 0o755)
            ip_fwd = root / "ip_forward"
            ip_fwd.write_text("1\n", encoding="utf-8")
            mountinfo = root / "mountinfo"
            mountinfo.write_text("", encoding="utf-8")
            args = mod.parse_args(["--node-local", "--bin-dir", str(root), "--work-dir", str(work_base)])

            class StickyIpPath(type(ip_fwd)):
                def write_text(self, data: str, *a: Any, **kw: Any) -> int:
                    return len(data)  # silently ignores restore; file stays "1"

            node = mod.Node(str(note_dir), str(root), str(ip_fwd), str(mountinfo), anchor=str(root), note_dir=str(note_dir))
            node.ip_forward = StickyIpPath(str(ip_fwd))
            run = mod.LocalRun(args, node, trusted_uids=frozenset({0, os.geteuid()}))
            run.acquire()
            cluster = run.make_cluster()
            if not isinstance(cluster, mod.RealCluster):
                self.fail("expected RealCluster")
            cluster.ip_forward_item = run.ledger.add("sysctl", "net.ipv4.ip_forward set to 1 (was 0)", f"echo 0 > {ip_fwd}", previous="0")  # type: ignore[union-attr]
            failures = mod.run_teardown(run.steps())
            self.assertTrue(any("is '1' after restoring '0'" in f for f in failures), failures)
            self.assertTrue(pathlib.Path(run.teardown["recovery_note"]).is_file())

    def test_exception_in_middle_with_closed_stderr_cleans_up_acquired_only(self) -> None:
        class BrokenStream:
            def write(self, _s: str) -> int:
                raise BrokenPipeError("ssh output gone")

            def flush(self) -> None:
                raise BrokenPipeError("ssh output gone")

        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            os.chmod(root, 0o755)
            note_dir = root / "run"
            work_base = root / "work"
            for d in (note_dir, work_base):
                d.mkdir(mode=0o755)
                os.chmod(d, 0o755)
            stale = work_base / f"{mod.RUN_DIR_PREFIX}foreign"
            stale.mkdir()
            (stale / "keep").write_text("x", encoding="utf-8")
            mountinfo = root / "mountinfo"
            mountinfo.write_text("", encoding="utf-8")
            args = mod.parse_args(["--fake-runtime", "--bin-dir", str(root), "--work-dir", str(work_base)])
            node = mod.Node(str(note_dir), str(root), str(root / "ip"), str(mountinfo), anchor=str(root), note_dir=str(note_dir))
            with (
                mock.patch.object(sys, "stderr", BrokenStream()),
                mock.patch.object(mod, "resolve_clients", side_effect=RuntimeError("mid-run crash")),
            ):
                with self.assertRaisesRegex(RuntimeError, "mid-run crash"):
                    mod.run_local(args, node=node, guard=mod.SignalGuard())
            # Acquired run_dir and recovery note were cleaned up; stale dir and explicit work_base survived.
            self.assertEqual([p.name for p in work_base.iterdir()], [stale.name])
            self.assertEqual(list(note_dir.glob(f"{mod.RECOVERY_NOTE_PREFIX}*")), [])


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
        # Frontend readiness probe bundles wget's connect output and fetched payload atomically into one file.
        frontend = templates["frontend.yaml"]
        probe = frontend[frontend.index("readinessProbe:") : frontend.index("volumeMounts:")]
        self.assertIn('wget -T 2 -O "${t}.body" "${BACKEND_URL}/${TOKEN}/message" 2>"${t}.err"', probe)
        self.assertIn('mv "${t}.out" /srv/www/backend-probe', probe)
        self.assertNotIn("/srv/www/backend-connect", probe)
        self.assertNotIn("/srv/www/backend-message", probe)
        self.assertIn('value: "http://{{ include "rk-two-tier.backendHost" . }}:{{ .Values.backend.port }}"', frontend)
        self.assertIn("{{ .Release.Name }}-backend.{{ .Release.Namespace }}.svc.{{ .Values.clusterDomain }}.", templates["_helpers.tpl"])
        self.assertFalse([p for p in mod.CHART_DIR.rglob("*") if p.suffix == ".md"])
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
        cm = {
            "metadata": {
                "managedFields": [
                    {"manager": "helm", "operation": "Apply", "fieldsV1": {"f:data": {"f:message": {}}}},
                    {"manager": "helm", "operation": "Apply", "subresource": "status", "fieldsV1": {"f:data": {"f:other": {}}}},
                ]
            }
        }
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
        self.assertIn("timeline", small["install"]["rollout"])
        self.assertNotIn("argv", small["install"]["cmd"])
        self.assertEqual(small["install"]["cmd"]["rc"], 0)
        long_cmd = cmd("helm", "get", stdout="x" * 5000)
        self.assertLess(len(mod.compact(long_cmd)["stdout"]), 1600)
        self.assertEqual(ev["install"]["at_return"]["objects"]["deployments"][0]["spec"]["replicas"], 1)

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
                return 200, {"items": [], "metadata": {"resourceVersion": "1"}}

        class StubWatch:
            def __init__(self, _kube: Any, ns: str) -> None:
                self.ns = ns

            def start(self) -> "StubWatch":
                return self

            def wait_for(self, _done: Any, _timeout: float) -> bool:
                return True

            def stop(self) -> None:
                pass

            def evidence(self) -> dict[str, Any]:
                return {"namespace": self.ns, "t0_mono": M0, "baseline": {}, "streams": {}, "events": []}

        chart = mod.chart_inputs()
        with mock.patch.object(mod, "SETTLE_TIMEOUT_S", 0.0):
            ev = mod.Lifecycle(slot, {"version": "v"}, Rec(), Kube(), mode, chart, mod.CHART_DIR, watch_factory=StubWatch).run()  # type: ignore[arg-type]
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
                # Both keep-history AND plain uninstall of a healthy release are executed.
                steps = [c["step"] for c in helm_calls]
                self.assertIn(f"helm{slot}/uninstall-keep-history", steps)
                self.assertIn(f"helm{slot}/plain-install", steps)
                self.assertIn(f"helm{slot}/plain-uninstall", steps)
                impossible = [c for c in helm_calls if c["step"].endswith("/install-impossible")][0]["display"]
                self.assertEqual("backend.serve=false" in impossible, mode == mod.MODE_REAL)

    def test_client_environment_is_neutral(self) -> None:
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
        for bad in (
            [],
            ["--node-local", "--fake-runtime"],
            ["--ssh-host=-oProxyCommand=id"],
            ["--node-local", "--work-dir", "/"],
            ["--node-local", "--work-dir", "/tmp/a/../b"],
            ["--node-local", "--helm", "5"],
            ["--node-local", "--helm", "3,3"],
            ["--node-local", "--cluster-domain", "example.org"],
            ["--node-local", "--coredns-image", "registry.k8s.io/coredns/coredns:v1.13.1"],
        ):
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
        args_exp = self.args("--ssh-host", "example-node", "--work-dir", "/tmp/w", "--helm", "4", "--keep-workdir", "--evidence-out", "/tmp/ev.json")
        argv = mod.remote_argv(args_exp)
        self.assertEqual(argv[argv.index("--work-dir") + 1], "/tmp/w")
        self.assertEqual(argv[argv.index("--helm") + 1], "4")
        self.assertIn("--keep-workdir", argv)
        self.assertNotIn("--fake-runtime", argv)
        # Default (work_dir_explicit=False) omits --work-dir so remote LocalRun owns its own default work dir.
        argv_default = mod.remote_argv(self.args("--ssh-host", "example-node", "--helm", "4"))
        self.assertNotIn("--work-dir", argv_default)
        rname = mod.make_run_name()
        nonce = mod.make_artifact_nonce()
        cmd_str = mod.remote_run_script(args_exp, run_name=rname, artifact_nonce=nonce)
        self.assertNotIn("\n", cmd_str)
        self.assertTrue(cmd_str.startswith("sudo -n env PYTHONDONTWRITEBYTECODE=1 python3 -I -B -c "))
        self.assertIn(mod.DEFAULT_SSH_STAGE_BASE, cmd_str)
        self.assertIn(rname, cmd_str)
        self.assertIn(nonce, cmd_str)
        self.assertIn("O_NOFOLLOW", cmd_str)
        self.assertIn("umask=0o022", cmd_str)
        self.assertIn("--work-dir", cmd_str)
        self.assertIn("--keep-workdir", cmd_str)


class TestR3ReviewFindings(EvidenceCase):
    """Fail-before regression tests for all 10 P0/P1 findings and 2 P2s from the Astra R2 review."""

    # --- Finding 1 (P0): EC2 simultaneous readiness + strict requested_rv < ready_rv ---

    def test_r3_1_backend_availability_loss_before_frontend_ready_fails(self) -> None:
        """Backend becomes ready, then loses availability BEFORE frontend becomes ready."""
        for slot in mod.HELM_SLOTS:
            for op, check_id in (
                ("install", "install-wait-observes-readiness"),
                ("upgrade", "upgrade-wait-observes-readiness"),
                ("rollback", "rollback-wait-observes-readiness"),
            ):
                ev = good_evidence(slot)
                events = ev[op]["rollout"]["events"]
                # Find backend's ready Deployment event and frontend's ready Deployment event.
                b_idx = max(i for i, e in enumerate(events) if e["kind"] == "deployments" and e["object"]["metadata"].get("name") == f"{REL}-backend")
                f_idx = max(i for i, e in enumerate(events) if e["kind"] == "deployments" and e["object"]["metadata"].get("name") == f"{REL}-frontend")
                self.assertLess(b_idx, f_idx)
                # Insert a backend availability loss strictly AFTER backend ready and BEFORE frontend ready.
                b_lost = copy.deepcopy(events[b_idx])
                b_lost["object"]["status"]["availableReplicas"] = 0
                b_lost["object"]["status"]["readyReplicas"] = 0
                b_lost["object"]["status"]["conditions"][0]["status"] = "False"
                events.insert(b_idx + 1, b_lost)
                # Re-number RVs strictly ascending so the timeline is valid.
                base_rv = int(events[0]["rv"])
                for offset, e in enumerate(events):
                    e["rv"] = str(base_rv + offset)
                self.assert_only_fails(ev, check_id)

    def test_r3_1_backend_availability_loss_before_deployed_secret_fails(self) -> None:
        """Both Deployments become ready together, then backend loses availability before `deployed` Secret RV."""
        ev = good_evidence("4")
        events = ev["install"]["rollout"]["events"]
        b_idx = max(i for i, e in enumerate(events) if e["kind"] == "deployments" and e["object"]["metadata"].get("name") == f"{REL}-backend")
        sec_idx = max(i for i, e in enumerate(events) if e["kind"] == "secrets")
        b_lost = copy.deepcopy(events[b_idx])
        b_lost["object"]["status"]["availableReplicas"] = 0
        b_lost["object"]["status"]["readyReplicas"] = 0
        b_lost["object"]["status"]["conditions"][0]["status"] = "False"
        events.insert(sec_idx, b_lost)
        base_rv = int(events[0]["rv"])
        for offset, e in enumerate(events):
            e["rv"] = str(base_rv + offset)
        self.assert_only_fails(ev, "install-wait-observes-readiness")

    def test_r3_1_requested_rv_equal_to_ready_rv_fails(self) -> None:
        """Direct strict `requested_rv < ready_rv` enforcement even if `waited` was True."""
        ev = good_evidence("4")
        events = ev["install"]["rollout"]["events"]
        # Give all events before the deployed Secret the exact same RV so requested_rv == ready_rv.
        first_rv = events[0]["rv"]
        sec_idx = max(i for i, e in enumerate(events) if e["kind"] == "secrets")
        for i in range(sec_idx):
            events[i]["rv"] = first_rv
        events[sec_idx]["rv"] = str(int(first_rv) + 1)
        self.assert_only_fails(ev, "install-wait-observes-readiness", "not strictly after its template was requested")

    # --- Finding 2 (P1): Timeout control requires positive replicas, Ready=False, probe failure ---

    def test_r3_2_zero_replicas_and_no_pods_or_events_at_timeout_fails(self) -> None:
        for slot in mod.HELM_SLOTS:
            for mode in (mod.MODE_REAL, mod.MODE_FAKE):
                ev = good_evidence(slot, mode)
                for dep in ev["wait_timeout"]["at_return"]["objects"]["deployments"]:
                    dep["spec"]["replicas"] = 0
                ev["wait_timeout"]["at_return"]["objects"]["replicasets"] = []
                ev["wait_timeout"]["at_return"]["objects"]["pods"] = []
                ev["wait_timeout"]["events"]["json"]["items"] = []
                self.assert_only_fails(ev, "wait-fails-with-timeout")

    def test_r3_2_missing_pod_ready_condition_at_timeout_fails(self) -> None:
        for slot in mod.HELM_SLOTS:
            ev = good_evidence(slot, mod.MODE_REAL)
            for p in ev["wait_timeout"]["at_return"]["objects"]["pods"]:
                p["status"]["conditions"] = []
            self.assert_only_fails(ev, "wait-fails-with-timeout", "want 'False'")

    # --- Finding 3 (P1): Atomic single-file payload + peer capture and single HTTP read ---

    def test_r3_3_frontend_template_and_cross_pod_use_single_atomic_probe_file(self) -> None:
        frontend = (mod.CHART_DIR / "templates" / "frontend.yaml").read_text(encoding="utf-8")
        probe = frontend[frontend.index("readinessProbe:") : frontend.index("volumeMounts:")]
        self.assertIn("/srv/www/backend-probe", probe)
        self.assertNotIn("/srv/www/backend-connect", probe)
        self.assertNotIn("/srv/www/backend-message", probe)

        # Verify Lifecycle.cross_pod performs only ONE HTTP path fetch (`/backend-probe`).
        paths_fetched: list[str] = []
        atomic_body = f"===CONNECT===\n{wget_connect_text()}\n===PAYLOAD===\nv1\n"

        def fake_http(host: str, port: int, path: str, timeout: float = 3.0) -> dict[str, Any]:
            paths_fetched.append(path)
            return {"status": 200, "body": atomic_body}

        chart = mod.chart_inputs()
        lc = mod.Lifecycle("4", {"version": "v4.3.2"}, object(), object(), mod.MODE_REAL, chart, mod.CHART_DIR)  # type: ignore[arg-type]
        with mock.patch.object(mod, "http_get_text", side_effect=fake_http):
            lc.cross_pod("install", world("4"), "v1")
        self.assertEqual(paths_fetched, ["/backend-probe"])

    # --- Finding 4 (P1): sys.stderr is None must not break log() or skip teardown ---

    def test_r3_4_none_stderr_does_not_raise_or_skip_teardown(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            os.chmod(root, 0o755)
            note_dir = root / "run"
            work_base = root / "work"
            for d in (note_dir, work_base):
                d.mkdir(mode=0o755)
                os.chmod(d, 0o755)
            mountinfo = root / "mountinfo"
            mountinfo.write_text("", encoding="utf-8")
            args = mod.parse_args(["--fake-runtime", "--bin-dir", str(root), "--work-dir", str(work_base)])
            node = mod.Node(str(note_dir), str(root), str(root / "ip"), str(mountinfo), anchor=str(root), note_dir=str(note_dir))
            with (
                mock.patch.object(sys, "stderr", None),
                mock.patch.object(mod, "resolve_clients", side_effect=RuntimeError("mid-run crash")),
            ):
                mod.log("safe with sys.stderr is None")
                with self.assertRaisesRegex(RuntimeError, "mid-run crash"):
                    mod.run_local(args, node=node, guard=mod.SignalGuard())
            self.assertEqual(list(work_base.iterdir()), [])
            self.assertEqual(list(note_dir.glob(f"{mod.RECOVERY_NOTE_PREFIX}*")), [])

    # --- Finding 5 (P1): Node-local work directory must remain 0700 ---

    def test_r3_5_node_local_work_dir_is_strictly_0700(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            os.chmod(root, 0o755)
            note_dir = root / "run"
            work_base = root / "work"
            for d in (note_dir, work_base):
                d.mkdir(mode=0o755)
                os.chmod(d, 0o755)
            mountinfo = root / "mountinfo"
            mountinfo.write_text("", encoding="utf-8")
            args = mod.parse_args(["--node-local", "--bin-dir", str(root), "--work-dir", str(work_base)])
            node = mod.Node(str(note_dir), str(root), str(root / "ip"), str(mountinfo), anchor=str(root), note_dir=str(note_dir))
            run = mod.LocalRun(args, node, trusted_uids=frozenset({0, os.geteuid()}))
            run_dir = run.acquire()
            try:
                self.assertEqual(stat.S_IMODE(os.lstat(run_dir).st_mode), 0o700)
            finally:
                self.assertEqual(mod.run_teardown(run.steps()), [])

    # --- Finding 6 (P1): Client binaries copied into private 0700 staging & verified there ---

    def test_r3_6_resolve_clients_stages_verified_copies_into_private_0700_dir(self) -> None:
        import hashlib

        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            os.chmod(root, 0o755)
            shared_cache = root / "world-cache"
            shared_cache.mkdir()
            os.chmod(shared_cache, 0o777)
            stage_parent = root / "private-run"
            stage_parent.mkdir(mode=0o700)
            os.chmod(stage_parent, 0o700)

            plat = mod.pins.host_platform()
            kubectl_bytes = b"#!/bin/sh\necho kubectl-good\n"
            kubectl_sha = hashlib.sha256(kubectl_bytes).hexdigest()

            def make_tar(member_name: str, payload: bytes) -> tuple[bytes, str]:
                buf = io.BytesIO()
                with tarfile.open(fileobj=buf, mode="w:gz") as tf:
                    ti = tarfile.TarInfo(member_name)
                    ti.size = len(payload)
                    ti.mode = 0o755
                    tf.addfile(ti, io.BytesIO(payload))
                raw = buf.getvalue()
                return raw, hashlib.sha256(raw).hexdigest()

            h3_payload = b"#!/bin/sh\necho helm3-good\n"
            h4_payload = b"#!/bin/sh\necho helm4-good\n"
            h3_tar, h3_sha = make_tar("linux/helm", h3_payload)
            h4_tar, h4_sha = make_tar("linux/helm", h4_payload)

            fake_versions = {
                "kubectl": {mod.KUBECTL_SLOT: {"version": "v1.37.0", "artifacts": {plat: {"url": "https://x/k", "sha256": kubectl_sha}}}},
                "helm": {
                    "3": {"version": "v3.22.1", "artifacts": {plat: {"url": "https://x/h3.tgz", "sha256": h3_sha, "member": "linux/helm"}}},
                    "4": {"version": "v4.3.2", "artifacts": {plat: {"url": "https://x/h4.tgz", "sha256": h4_sha, "member": "linux/helm"}}},
                },
            }
            # Populate the shared world-writable cache.
            (shared_cache / "kubectl" / "v1.37.0").mkdir(parents=True)
            (shared_cache / "kubectl" / "v1.37.0" / "kubectl").write_bytes(kubectl_bytes)
            (shared_cache / "helm" / "v3.22.1").mkdir(parents=True)
            (shared_cache / "helm" / "v3.22.1" / "helm.archive").write_bytes(h3_tar)
            (shared_cache / "helm" / "v3.22.1" / "helm").write_bytes(h3_payload)
            (shared_cache / "helm" / "v4.3.2").mkdir(parents=True)
            (shared_cache / "helm" / "v4.3.2" / "helm.archive").write_bytes(h4_tar)
            (shared_cache / "helm" / "v4.3.2" / "helm").write_bytes(h4_payload)

            with mock.patch.object(mod.pins, "load_versions", return_value=fake_versions):
                bins, meta = mod.resolve_clients(shared_cache, stage_parent / "clients")

            # Every returned binary MUST live inside private 0700 staging, NOT in shared_cache!
            for name, bpath in bins.items():
                self.assertTrue(str(bpath).startswith(str(stage_parent / "clients") + "/"), (name, bpath))
                self.assertEqual(stat.S_IMODE(os.lstat(bpath).st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(os.lstat(stage_parent / "clients").st_mode), 0o700)
            # Mutating the shared cache afterwards cannot affect the staged executables!
            (shared_cache / "kubectl" / "v1.37.0" / "kubectl").write_bytes(b"EVIL")
            self.assertEqual(bins["kubectl"].read_bytes(), kubectl_bytes)
            self.assertEqual(meta["3"]["binary_sha256"], hashlib.sha256(h3_payload).hexdigest())

    # --- Finding 7 (P1): unmount_step must check (dev, ino) before enumerating/unmounting ---

    def test_r3_7_unmount_step_refuses_replacement_dir_without_unmounting(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            os.chmod(root, 0o755)
            note_dir = root / "run"
            work_base = root / "work"
            for d in (note_dir, work_base):
                d.mkdir(mode=0o755)
                os.chmod(d, 0o755)
            mountinfo = root / "mountinfo"
            unmounted_calls: list[str] = []

            class SpyNode(mod.Node):
                def umount(self, mount_point: str) -> subprocess.CompletedProcess[str]:
                    unmounted_calls.append(mount_point)
                    return subprocess.CompletedProcess(["umount", "-l", mount_point], 0, "", "")

            args = mod.parse_args(["--node-local", "--bin-dir", str(root), "--work-dir", str(work_base)])
            node = SpyNode(str(note_dir), str(root), str(root / "ip"), str(mountinfo), anchor=str(root), note_dir=str(note_dir))
            run = mod.LocalRun(args, node, trusted_uids=frozenset({0, os.geteuid()}))
            run_dir = run.acquire()
            run.make_cluster()

            # Move run_dir aside and put a replacement directory at the same path with a mount beneath it.
            moved = root / "original-run-dir"
            replacement = root / "replacement-run-dir"
            replacement.mkdir()
            (replacement / "victim-mnt").mkdir()
            (replacement / "victim-mnt" / "keep.txt").write_text("do-not-touch", encoding="utf-8")
            run_dir.rename(moved)
            replacement.rename(run_dir)
            mountinfo.write_text(f"100 1 0:50 / {run_dir}/victim-mnt rw - tmpfs tmpfs rw\n", encoding="utf-8")

            failures = mod.run_teardown(run.steps())
            self.assertEqual(unmounted_calls, [], "umount must NOT be called on a replacement directory")
            self.assertTrue(any("pod mounts" in f and "no longer" in f for f in failures), failures)
            self.assertTrue((run_dir / "victim-mnt" / "keep.txt").exists())
            self.assertTrue(pathlib.Path(run.teardown["recovery_note"]).is_file())

    # --- Finding 8 (P1): Base dir & SSH staging cleanup failures propagate to FAIL ---

    def test_r3_8_local_base_dir_cleanup_failure_propagates_to_fail_with_note(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            os.chmod(root, 0o755)
            note_dir = root / "run"
            note_dir.mkdir(mode=0o755)
            os.chmod(note_dir, 0o755)
            mountinfo = root / "mountinfo"
            mountinfo.write_text("", encoding="utf-8")
            default_base = root / "default-base"
            args = mod.parse_args(["--node-local", "--bin-dir", str(root)])
            args.work_dir = str(default_base)
            args.work_dir_explicit = False
            node = mod.Node(str(note_dir), str(root), str(root / "ip"), str(mountinfo), anchor=str(root), note_dir=str(note_dir))
            run = mod.LocalRun(args, node, trusted_uids=frozenset({0, os.geteuid()}))
            run.acquire()
            # Drop a stray file into default_base so os.rmdir(default_base) fails with ENOTEMPTY.
            (default_base / "stray").write_text("x", encoding="utf-8")
            failures = mod.run_teardown(run.steps())
            self.assertTrue(any("base directory" in f for f in failures), failures)
            self.assertIn("recovery_note", run.teardown)
            self.assertTrue(pathlib.Path(run.teardown["recovery_note"]).is_file())

    def test_r3_8_run_remote_fails_verdict_when_staging_cleanup_fails(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            bin_dir = root / "bin"
            bin_dir.mkdir()
            for b in mod.cds.REQUIRED_BINS:
                (bin_dir / b).write_text("", encoding="utf-8")
            args = mod.parse_args(["--ssh-host", "example-node", "--bin-dir", str(bin_dir), "--work-dir", "/tmp/w"])
            rname = "run-" + "ab" * 12
            nonce = "cd" * 16
            stage_path = f"{mod.DEFAULT_SSH_STAGE_BASE}/{rname}"
            pass_json = json.dumps({"gate": mod.GATE, "mode": mod.MODE_REAL, "status": "PASS", "failures": [], "teardown": {}})
            meta_json = json.dumps({"child_rc": 0, "cleanup_ok": False, "cleanup_error": "rmdir busy", "stage_path": stage_path})
            framed = (
                f"\n__RK_HELM_ARTIFACT_BEGIN_{nonce}_meta__\n{base64.b64encode(meta_json.encode()).decode()}\n"
                f"__RK_HELM_ARTIFACT_END_{nonce}_meta__\n"
                f"\n__RK_HELM_ARTIFACT_BEGIN_{nonce}_report__\n{base64.b64encode(pass_json.encode()).decode()}\n"
                f"__RK_HELM_ARTIFACT_END_{nonce}_report__\n"
            ).encode("utf-8")

            class FakePopen:
                def __init__(self, argv: list[str], **kw: Any) -> None:
                    self.argv = argv
                    self.stdin = io.BytesIO()
                    self.stdout = io.BytesIO(framed)
                    self.stderr = io.BytesIO(b"remote stage cleanup failed\n")
                    self.returncode = 1

                def wait(self, timeout: float | None = None) -> int:
                    return self.returncode

                def poll(self) -> int:
                    return self.returncode

            with (
                mock.patch.object(mod, "make_run_name", return_value=rname),
                mock.patch.object(mod, "make_artifact_nonce", return_value=nonce),
                mock.patch.object(subprocess, "Popen", side_effect=FakePopen),
            ):
                report = mod.run_remote(args)
            self.assertEqual(report["status"], "FAIL")
            self.assertTrue(any("remote staging cleanup failed" in f for f in report["failures"]), report["failures"])
            rec = report["teardown"].get("remote_staging_cleanup") or {}
            self.assertIs(rec.get("ok"), False)
            self.assertEqual(rec.get("error"), "rmdir busy")
            self.assertNotIn("recovery_note", rec)

    # --- Finding 9 (P1): ip_forward rechecked even when initially "1" ---

    def test_r3_9_ip_forward_initially_1_rechecked_and_drift_fails(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            os.chmod(root, 0o755)
            note_dir = root / "run"
            work_base = root / "work"
            for d in (note_dir, work_base):
                d.mkdir(mode=0o755)
                os.chmod(d, 0o755)
            ip_fwd = root / "ip_forward"
            mountinfo = root / "mountinfo"
            mountinfo.write_text("", encoding="utf-8")
            args = mod.parse_args(["--node-local", "--bin-dir", str(root), "--work-dir", str(work_base)])

            # Case A: starts at 1, stays at 1 -> PASS and reports both initial and final.
            ip_fwd.write_text("1\n", encoding="utf-8")
            node = mod.Node(str(note_dir), str(root), str(ip_fwd), str(mountinfo), anchor=str(root), note_dir=str(note_dir))
            run = mod.LocalRun(args, node, trusted_uids=frozenset({0, os.geteuid()}))
            run.acquire()
            cluster = run.make_cluster()
            assert isinstance(cluster, mod.RealCluster)
            cluster.ip_forward_initial = "1"
            self.assertEqual(mod.run_teardown(run.steps()), [])
            self.assertEqual(run.teardown.get("ip_forward_initial"), "1")
            self.assertEqual(run.teardown.get("ip_forward_final"), "1")

            # Case B: starts at 1, drifts to 0 during run -> FAILS and restores 1.
            ip_fwd.write_text("0\n", encoding="utf-8")
            run2 = mod.LocalRun(args, node, trusted_uids=frozenset({0, os.geteuid()}))
            run2.acquire()
            cluster2 = run2.make_cluster()
            assert isinstance(cluster2, mod.RealCluster)
            cluster2.ip_forward_initial = "1"
            failures = mod.run_teardown(run2.steps())
            self.assertTrue(any("net.ipv4.ip_forward" in f for f in failures), failures)
            self.assertEqual(ip_fwd.read_text(encoding="utf-8").strip(), "1")
            self.assertEqual(run2.teardown.get("ip_forward_initial"), "1")
            self.assertEqual(run2.teardown.get("ip_forward_final"), "1")

    # --- Finding 10 (P1): Per-node lock prevents concurrent real runs ---

    def test_r3_10_per_node_lock_excludes_concurrent_real_runs_until_teardown(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            os.chmod(root, 0o755)
            run_parent = root / "run"
            cg_root = root / "cgroup"
            work_base = root / "work"
            bin_dir = root / "bin"
            for d in (run_parent, cg_root, work_base, bin_dir):
                d.mkdir(mode=0o755)
                os.chmod(d, 0o755)
            for b in mod.cds.REQUIRED_BINS:
                (bin_dir / b).write_text("", encoding="utf-8")
            ip_fwd = root / "ip_forward"
            ip_fwd.write_text("1\n", encoding="utf-8")
            mountinfo = root / "mountinfo"
            mountinfo.write_text("", encoding="utf-8")

            args = mod.parse_args(["--node-local", "--bin-dir", str(bin_dir), "--work-dir", str(work_base)])
            uids = frozenset({0, os.geteuid()})
            node = mod.Node(str(run_parent), str(cg_root), str(ip_fwd), str(mountinfo), anchor=str(root), note_dir=str(run_parent), lock_uids=uids)

            # Run 1 acquires the per-node lock (we stop right after lock acquisition via mocked spawn).
            run1 = mod.LocalRun(args, node, trusted_uids=uids)
            run1.acquire()
            c1 = run1.make_cluster()
            nft_calls = 0

            def fake_nft() -> bool:
                nonlocal nft_calls
                nft_calls += 1
                return False

            with (
                mock.patch.object(os, "geteuid", return_value=0),
                mock.patch.object(mod.cds, "nft_table_exists", side_effect=fake_nft),
                mock.patch.object(mod.cds, "ensure_cni_plugins", side_effect=mod.VerificationError("stop-after-lock")),
            ):
                with self.assertRaisesRegex(mod.VerificationError, "stop-after-lock"):
                    c1.start()
            self.assertEqual(nft_calls, 1)

            # While run1 has not torn down yet, run2 MUST fail on lock exclusion BEFORE nft_table_exists!
            run2 = mod.LocalRun(args, node, trusted_uids=uids)
            run2.acquire()
            c2 = run2.make_cluster()
            with (
                mock.patch.object(os, "geteuid", return_value=0),
                mock.patch.object(mod.cds, "nft_table_exists", side_effect=fake_nft),
            ):
                with self.assertRaisesRegex(mod.VerificationError, "already active"):
                    c2.start()
            self.assertEqual(nft_calls, 1, "run2 must fail on node lock BEFORE nftables precheck")
            self.assertEqual(mod.run_teardown(run2.steps()), [])

            # After run1 completes teardown, a 3rd run CAN acquire the lock again.
            self.assertEqual(mod.run_teardown(run1.steps()), [])
            run3 = mod.LocalRun(args, node, trusted_uids=uids)
            run3.acquire()
            c3 = run3.make_cluster()
            with (
                mock.patch.object(os, "geteuid", return_value=0),
                mock.patch.object(mod.cds, "nft_table_exists", side_effect=fake_nft),
                mock.patch.object(mod.cds, "ensure_cni_plugins", side_effect=mod.VerificationError("stop-3")),
            ):
                with self.assertRaisesRegex(mod.VerificationError, "stop-3"):
                    c3.start()
            self.assertEqual(nft_calls, 2)
            self.assertEqual(mod.run_teardown(run3.steps()), [])

    # --- P2 #1: Compact report preserves timeout Pod UID, container state, and probe event ---

    def test_r3_p2_1_compact_report_preserves_timeout_pod_uid_containers_and_probe_event(self) -> None:
        ev = good_evidence("4", mod.MODE_REAL)
        small = mod.compact(ev)
        wt_pods = small["wait_timeout"]["at_return"]["objects"]["pods"]
        backend_pod = [p for p in wt_pods if "-backend-" in p["name"]][0]
        self.assertTrue(backend_pod.get("uid"))
        self.assertTrue(backend_pod.get("containers"))
        self.assertIs(backend_pod["containers"][0].get("running"), True)
        wt_events = small["wait_timeout"]["events"].get("events") or []
        matching = [
            e
            for e in wt_events
            if e.get("uid") == backend_pod["uid"]
            and e.get("reason") == "Unhealthy"
            and str(e.get("message") or "").startswith("Readiness probe failed")
        ]
        self.assertTrue(matching, wt_events)

    # --- P2 #2: CoreDNS setup captures UIDs directly from `kubectl create -f ... -o json` ---

    def test_r3_p2_2_setup_cluster_dns_captures_uids_from_kubectl_create_json(self) -> None:
        helper = TestClusterDnsFinding6()
        created, state = helper.good_dns_state()
        calls: list[tuple[str, list[str]]] = []

        class Rec:
            def run(self, step: str, tool: str, args: list[str], timeout: float = 60.0, parse_json: bool = False) -> dict[str, Any]:
                calls.append((step, list(args)))
                if step == "cluster-dns/preexisting":
                    return cmd(tool, *args, stdout="")
                if step == "cluster-dns/create":
                    items = []
                    for o in mod.coredns_fixture_list(helper.IMAGE, helper.CLUSTER_DNS, helper.DOMAIN)["items"]:
                        o = copy.deepcopy(o)
                        o["metadata"]["uid"] = created[mod.fixture_key(o)]
                        items.append(o)
                    return cmd(tool, *args, stdout=json.dumps({"apiVersion": "v1", "kind": "List", "items": items}))
                raise AssertionError(f"unexpected extra kubectl step {step!r}")

        class Kube:
            def get(self, path: str, timeout: float = 15.0) -> tuple[int, Any]:
                if path.endswith("/deployments/coredns"):
                    return 200, state["deployment"]
                if path.endswith("/services/kube-dns"):
                    return 200, state["service"]
                if path.endswith("/replicasets"):
                    return 200, {"items": state["replicasets"]}
                if path.endswith("/pods"):
                    return 200, {"items": state["pods"]}
                if path.endswith("/endpointslices"):
                    return 200, {"items": state["endpointslices"]}
                return 404, {}

        with tempfile.TemporaryDirectory() as td:
            info = mod.setup_cluster_dns(Rec(), Kube(), pathlib.Path(td), helper.IMAGE, helper.CLUSTER_DNS, helper.DOMAIN, True, 1.0)
        self.assertEqual([c[0] for c in calls], ["cluster-dns/preexisting", "cluster-dns/create"])
        self.assertEqual(calls[1][1][:2], ["create", "-f"])
        self.assertIn("-o", calls[1][1])
        self.assertIn("json", calls[1][1])
        self.assertEqual(info["created"], created)

    def test_r3_extra_closed_fd2_subprocess_and_log_exception_in_teardown(self) -> None:
        """Real Python startup with fd 2 closed (`sys.stderr is None`) and `log()` raising during teardown."""
        script = (
            "import sys; sys.path.insert(0, " + repr(str(TOOLS_DIR)) + "); "
            "import test_helm_chart_installs as mod; "
            "assert sys.stderr is None; mod.log('closed fd2 ok'); print('OK')"
        )
        proc = subprocess.run(
            [sys.executable, "-c", script],
            preexec_fn=lambda: os.close(2),
            stdout=subprocess.PIPE,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(proc.stdout.strip(), "OK")

        # Even if log() itself raises unexpectedly, teardown's finally still executes run_teardown.
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            os.chmod(root, 0o755)
            note_dir = root / "run"
            work_base = root / "work"
            for d in (note_dir, work_base):
                d.mkdir(mode=0o755)
                os.chmod(d, 0o755)
            mountinfo = root / "mountinfo"
            mountinfo.write_text("", encoding="utf-8")
            args = mod.parse_args(["--fake-runtime", "--bin-dir", str(root), "--work-dir", str(work_base)])
            node = mod.Node(str(note_dir), str(root), str(root / "ip"), str(mountinfo), anchor=str(root), note_dir=str(note_dir))
            with (
                mock.patch.object(mod, "log", side_effect=RuntimeError("log exploded")),
                mock.patch.object(mod, "resolve_clients", side_effect=RuntimeError("mid-run crash")),
            ):
                with self.assertRaises(RuntimeError):
                    mod.run_local(args, node=node, guard=mod.SignalGuard())
            self.assertEqual(list(work_base.iterdir()), [])
            self.assertEqual(list(note_dir.glob(f"{mod.RECOVERY_NOTE_PREFIX}*")), [])

    def test_r3_extra_resolve_clients_rejects_tampered_shared_cache(self) -> None:
        import hashlib

        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            os.chmod(root, 0o755)
            shared_cache = root / "world-cache"
            shared_cache.mkdir()
            os.chmod(shared_cache, 0o777)
            stage_parent = root / "private-run"
            stage_parent.mkdir(mode=0o700)
            os.chmod(stage_parent, 0o700)
            plat = mod.pins.host_platform()
            good_sha = hashlib.sha256(b"good-kubectl").hexdigest()
            fake_versions = {
                "kubectl": {mod.KUBECTL_SLOT: {"version": "v1.37.0", "artifacts": {plat: {"url": "https://x/k", "sha256": good_sha}}}},
                "helm": {"3": {"version": "v3.22.1", "artifacts": {}}, "4": {"version": "v4.3.2", "artifacts": {}}},
            }
            (shared_cache / "kubectl" / "v1.37.0").mkdir(parents=True)
            (shared_cache / "kubectl" / "v1.37.0" / "kubectl").write_bytes(b"TAMPERED")
            with mock.patch.object(mod.pins, "load_versions", return_value=fake_versions):
                with self.assertRaisesRegex(mod.VerificationError, "failed SHA-256 verification"):
                    mod.resolve_clients(shared_cache, stage_parent / "clients")

    def test_r3_extra_node_lock_rejects_symlink_and_untrusted_owner(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            os.chmod(root, 0o755)
            run_parent = root / "run"
            run_parent.mkdir(mode=0o755)
            os.chmod(run_parent, 0o755)
            uids = frozenset({0, os.geteuid()})
            # Symlink at lock path rejected via O_NOFOLLOW.
            (run_parent / mod.NODE_LOCK_NAME).symlink_to(root / "target")
            with self.assertRaisesRegex(mod.VerificationError, "could not open per-node lock"):
                mod.acquire_node_lock(run_parent, uids, anchor=str(root), lock_uids=uids)
            (run_parent / mod.NODE_LOCK_NAME).unlink()
            # Untrusted owner (e.g. non-root when lock_uids={0}) rejected.
            if os.geteuid() != 0:
                with self.assertRaisesRegex(mod.VerificationError, "owned by untrusted uid"):
                    mod.acquire_node_lock(run_parent, uids, anchor=str(root), lock_uids=frozenset({0}))


class TestR4PolishFixes(EvidenceCase):
    """Regression tests for all 5 R4 Astra review findings (P0-1, P1-2..P1-5)."""

    # --- P0-1: Every workload watch stream must demonstrate MVCC progress >= deployed_rv ---

    def test_r4_p0_1_unprogressed_workload_stream_fails_and_blocks_watch_close(self) -> None:
        """If any workload stream (deployments/replicasets/pods) has not proved RV >= deployed_rv,
        rollout_observed() must be False and analyze_rollout() must FAIL."""
        for slot in mod.HELM_SLOTS:
            for op, check_id in (
                ("install", "install-wait-observes-readiness"),
                ("upgrade", "upgrade-wait-observes-readiness"),
                ("rollback", "rollback-wait-observes-readiness"),
            ):
                for lagging_kind in ("deployments", "replicasets", "pods"):
                    ev = good_evidence(slot)
                    rollout = ev[op]["rollout"]
                    deployed_rv = max(int(e["rv"]) for e in rollout["events"] if e["kind"] == "secrets")
                    # Strip any event/bookmark >= deployed_rv from lagging_kind so it stops before deployed_rv.
                    rollout["events"] = [
                        e
                        for e in rollout["events"]
                        if not (e["kind"] == lagging_kind and int(e["rv"]) >= deployed_rv)
                    ]
                    expect = mod.expectation_from_evidence(ev, op)
                    self.assertFalse(
                        mod.rollout_observed(rollout, expect),
                        f"watch must not close while {lagging_kind} has not reached deployed_rv={deployed_rv}",
                    )
                    self.assert_only_fails(ev, check_id, f"watch {lagging_kind}:")

    def test_r4_p0_1_delayed_pod_readiness_loss_at_deployed_rv_minus_1_fails_all_six(self) -> None:
        """Astra exact replay: delaying a backend Pod Ready=False event at deployed_rv - 1
        fails all 6 evaluations once delivered before the stream's progress reaches deployed_rv."""
        for slot in mod.HELM_SLOTS:
            for op, check_id in (
                ("install", "install-wait-observes-readiness"),
                ("upgrade", "upgrade-wait-observes-readiness"),
                ("rollback", "rollback-wait-observes-readiness"),
            ):
                ev = good_evidence(slot)
                events = ev[op]["rollout"]["events"]
                sec_idx = max(i for i, e in enumerate(events) if e["kind"] == "secrets")
                pod_idx = max(
                    i
                    for i, e in enumerate(events)
                    if e["kind"] == "pods"
                    and e["type"] != "BOOKMARK"
                    and e["object"]["metadata"]["name"].startswith(f"{REL}-backend-")
                )
                lost = copy.deepcopy(events[pod_idx])
                lost["object"]["status"]["conditions"][0]["status"] = "False"
                events.insert(sec_idx, lost)
                base_rv = int(events[0]["rv"])
                for offset, e in enumerate(events):
                    e["rv"] = str(base_rv + offset)
                self.assert_only_fails(ev, check_id)

    # --- P1-2: Client cache miss must NEVER write outside private 0700 run_dir/clients ---

    def test_r4_p1_2_cache_miss_never_writes_to_external_cache_or_symlinked_subdir(self) -> None:
        import hashlib

        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            os.chmod(root, 0o755)
            # Trusted cache root (owned by us, 0755), but containing a symlinked tool subdir
            # and a world-writable version subdir!
            cache = root / "trusted-cache"
            cache.mkdir(mode=0o755)
            os.chmod(cache, 0o755)
            victim_dir = root / "victim"
            victim_dir.mkdir(mode=0o755)
            (cache / "kubectl").symlink_to(victim_dir)
            ww_ver = cache / "helm" / "v3.22.1"
            ww_ver.mkdir(parents=True)
            os.chmod(ww_ver, 0o777)

            stage_parent = root / "private-run"
            stage_parent.mkdir(mode=0o700)
            os.chmod(stage_parent, 0o700)
            stage_dir = stage_parent / "clients"

            plat = mod.pins.host_platform()
            kubectl_bytes = b"#!/bin/sh\necho kubectl-dl\n"
            kubectl_sha = hashlib.sha256(kubectl_bytes).hexdigest()

            def make_tar(member_name: str, payload: bytes) -> tuple[bytes, str]:
                buf = io.BytesIO()
                with tarfile.open(fileobj=buf, mode="w:gz") as tf:
                    ti = tarfile.TarInfo(member_name)
                    ti.size = len(payload)
                    ti.mode = 0o755
                    tf.addfile(ti, io.BytesIO(payload))
                raw = buf.getvalue()
                return raw, hashlib.sha256(raw).hexdigest()

            h3_payload = b"#!/bin/sh\necho helm3-dl\n"
            h4_payload = b"#!/bin/sh\necho helm4-dl\n"
            h3_tar, h3_sha = make_tar("linux/helm", h3_payload)
            h4_tar, h4_sha = make_tar("linux/helm", h4_payload)

            fake_versions = {
                "kubectl": {mod.KUBECTL_SLOT: {"version": "v1.37.0", "artifacts": {plat: {"url": "https://x/k", "sha256": kubectl_sha}}}},
                "helm": {
                    "3": {"version": "v3.22.1", "artifacts": {plat: {"url": "https://x/h3.tgz", "sha256": h3_sha, "member": "linux/helm"}}},
                    "4": {"version": "v4.3.2", "artifacts": {plat: {"url": "https://x/h4.tgz", "sha256": h4_sha, "member": "linux/helm"}}},
                },
            }

            install_targets: list[pathlib.Path] = []

            def fake_install_pin(target_cache: pathlib.Path, pin: Any, log: Any = None) -> pathlib.Path:
                install_targets.append(target_cache)
                dest = mod.pins.pin_path(target_cache, pin)
                dest.parent.mkdir(parents=True, exist_ok=True)
                if pin.tool == "kubectl":
                    dest.write_bytes(kubectl_bytes)
                elif pin.slot == "3":
                    mod.pins.archive_path(dest).write_bytes(h3_tar)
                    dest.write_bytes(h3_payload)
                else:
                    mod.pins.archive_path(dest).write_bytes(h4_tar)
                    dest.write_bytes(h4_payload)
                return dest

            uids = frozenset({0, os.geteuid()})
            with (
                mock.patch.object(mod.pins, "load_versions", return_value=fake_versions),
                mock.patch.object(mod.pins, "install_pin", side_effect=fake_install_pin),
            ):
                bins, meta = mod.resolve_clients(cache, stage_dir, trusted_uids=uids, anchor=str(root))

            self.assertEqual(len(install_targets), 3)
            for t in install_targets:
                self.assertTrue(
                    str(t).startswith(str(stage_dir) + "/"),
                    f"install_pin must ONLY target private staging {stage_dir}, got {t}",
                )
            # Zero writes occurred outside run_dir/clients!
            self.assertEqual(list(victim_dir.iterdir()), [])
            self.assertEqual(list(ww_ver.iterdir()), [])
            self.assertFalse((cache / "helm" / "v4.3.2").exists())
            for name, bpath in bins.items():
                self.assertTrue(str(bpath).startswith(str(stage_dir) + "/"), (name, bpath))
                self.assertEqual(stat.S_IMODE(os.lstat(bpath).st_mode), 0o700)
            self.assertEqual(meta["3"]["binary_sha256"], hashlib.sha256(h3_payload).hexdigest())

    def test_r4_p0_1_rollout_watch_bookmarks_and_waited_fence(self) -> None:
        """RolloutWatch enables allowWatchBookmarks=true, ingests BOOKMARK progress,
        and Lifecycle.waited() fences lagging workload streams past deployed_rv."""
        opened_paths: list[str] = []

        class FakeConn:
            sock = None

            def close(self) -> None:
                pass

        class FakeResp:
            def __init__(self, lines: list[bytes]) -> None:
                self._lines = list(lines)
                self._gate = False

            def readline(self) -> bytes:
                if self._lines:
                    return self._lines.pop(0)
                time.sleep(0.05)
                return b""

        class FakeKube:
            def get(self, path: str, timeout: float = 15.0) -> tuple[int, Any]:
                return 200, {"metadata": {"resourceVersion": "100"}, "items": []}

        bm_line = json.dumps({"type": "BOOKMARK", "object": {"metadata": {"resourceVersion": "125"}}}).encode() + b"\n"

        def fake_open_watch(kube: Any, path: str, timeout: float = 10.0) -> tuple[Any, Any]:
            opened_paths.append(path)
            return FakeConn(), FakeResp([bm_line])

        with mock.patch.object(mod, "open_watch", side_effect=fake_open_watch):
            w = mod.RolloutWatch(FakeKube(), NS).start()
            try:
                ok = w.wait_for(
                    lambda ev: all(ev["streams"][k].get("progress_rv") == "125" for k in mod.WATCH_KINDS),
                    timeout_s=2.0,
                    interval_s=0.02,
                )
                self.assertTrue(ok, w.evidence())
            finally:
                w.stop()
        for p in opened_paths:
            self.assertIn("allowWatchBookmarks=true", p)

        # Verify Lifecycle.waited() fences lagging workload streams once deployed_rv is observed.
        base_rollout = good_rollout("4", "install", t_start=T0, m_start=M0, duration=6.5, base_rv=100)
        deployed_rv = max(int(e["rv"]) for e in base_rollout["events"] if e["kind"] == "secrets")
        lagging_events = [e for e in base_rollout["events"] if e["type"] != "BOOKMARK"]
        base_rollout["events"] = list(lagging_events)
        patched_paths: list[str] = []

        class FenceWatch:
            def __init__(self, kube: Any, ns: str) -> None:
                self.kube = kube
                self.ns = ns
                self.ev = copy.deepcopy(base_rollout)
                self.stopped = False

            def start(self) -> "FenceWatch":
                return self

            def wait_for(self, done: Any, timeout_s: float, interval_s: float = 0.05) -> bool:
                for _ in range(5):
                    if done(self.ev):
                        return True
                return False

            def stop(self) -> None:
                self.stopped = True

            def evidence(self) -> dict[str, Any]:
                return self.ev

        fw_holder: list[FenceWatch] = []

        def make_fw(kube: Any, ns: str) -> FenceWatch:
            fw = FenceWatch(kube, ns)
            fw_holder.append(fw)
            return fw

        snap_world = world("4", secrets=[release_secret(1, "deployed")])
        next_rv = [deployed_rv + 1]

        class FenceKube:
            def patch(self, path: str, body: dict[str, Any], timeout: float = 5.0) -> tuple[int, Any]:
                patched_paths.append(path)
                kind = next(k for k in mod.WORKLOAD_WATCH_KINDS if f"/{k}/" in path)
                rv_s = str(next_rv[0])
                next_rv[0] += 1
                fw_holder[0].ev["events"].append(
                    {
                        "kind": kind,
                        "type": "BOOKMARK",
                        "rv": rv_s,
                        "t_mono": M0 + 6.55,
                        "t_wall": T0 + 6.55,
                        "object": {"metadata": {"resourceVersion": rv_s}},
                    }
                )
                return 200, {}

        class FakeRec:
            def run(self, step: str, tool: str, args: list[str], timeout: float = 60.0, parse_json: bool = False) -> dict[str, Any]:
                return cmd(tool, *args, stdout="STATUS: deployed\n", start=T0, m_start=M0, duration=6.5)

        chart = {
            "name": "rk-two-tier",
            "version": "0.1.0",
            "message": "v1",
            "image": "x",
            "token": TOKEN,
            "cluster_domain": CLUSTER_DOMAIN,
            "replicas": {"backend": 1, "frontend": 1},
            "startup_delay_s": 5,
            "probe_initial_delay_s": 2,
        }
        lc = mod.Lifecycle("4", {"version": "v4.3.2"}, FakeRec(), FenceKube(), mod.MODE_REAL, chart, mod.CHART_DIR, watch_factory=make_fw)  # type: ignore[arg-type]
        with mock.patch.object(mod, "snapshot", return_value=snap_world):
            res = lc.waited("install", "v1", "install", REL, str(mod.CHART_DIR))
        self.assertTrue(res["rollout_seen_before_watch_closed"])
        self.assertEqual(len(patched_paths), 3)
        for kind in mod.WORKLOAD_WATCH_KINDS:
            self.assertTrue(any(f"/{kind}/" in p and f"fieldManager={mod.FIELD_MANAGER_WATCH_FENCE}" in p for p in patched_paths), patched_paths)


class _RemoteStageHelpers:
    """Shared virtual-root and tar helpers for R11/R12 remote-staging unit tests."""

    _VIRTUAL_ROOT_SHIM = (
        "import errno, os, subprocess, sys\n"
        "_VROOT = os.environ.pop('_RK_TEST_VROOT')\n"
        "_STAGE_BASE = os.environ.pop('_RK_TEST_STAGE_BASE', '/var/lib/rustkube-helm-chart-installs-stage')\n"
        "_NONROOT_INOS = {int(x) for x in os.environ.pop('_RK_TEST_NONROOT_INOS', '').split(',') if x}\n"
        "_NONGID0_INOS = {int(x) for x in os.environ.pop('_RK_TEST_NONGID0_INOS', '').split(',') if x}\n"
        "_FORCE_CLEANUP_ERR = os.environ.pop('_RK_TEST_FORCE_CLEANUP_ERR', '') == '1'\n"
        "_REAL_UID = os.geteuid()\n"
        "_REAL_GID = os.getegid()\n"
        "_orig_open = os.open\n"
        "_orig_fstat = os.fstat\n"
        "_orig_lstat = os.lstat\n"
        "_orig_rmdir = os.rmdir\n"
        "_orig_fchown = os.fchown\n"
        "_orig_popen = subprocess.Popen\n"
        "def _map_stat(st):\n"
        "    uid = 1000 if st.st_ino in _NONROOT_INOS else (0 if st.st_uid == _REAL_UID else st.st_uid)\n"
        "    gid = 1000 if st.st_ino in _NONGID0_INOS else (0 if st.st_gid == _REAL_GID else st.st_gid)\n"
        "    return os.stat_result((\n"
        "        st.st_mode, st.st_ino, st.st_dev, st.st_nlink,\n"
        "        uid, gid, st.st_size, st.st_atime, st.st_mtime, st.st_ctime,\n"
        "    ))\n"
        "def _v_open(path, flags, mode=0o777, *, dir_fd=None):\n"
        "    if dir_fd is None and path == '/':\n"
        "        return _orig_open(_VROOT, flags, mode)\n"
        "    if dir_fd is None:\n"
        "        return _orig_open(path, flags, mode)\n"
        "    return _orig_open(path, flags, mode, dir_fd=dir_fd)\n"
        "def _v_fstat(fd):\n"
        "    return _map_stat(_orig_fstat(fd))\n"
        "def _v_lstat(path, *, dir_fd=None):\n"
        "    return _map_stat(_orig_lstat(path) if dir_fd is None else _orig_lstat(path, dir_fd=dir_fd))\n"
        "def _v_rmdir(path, *, dir_fd=None):\n"
        "    if _FORCE_CLEANUP_ERR and isinstance(path, str) and path.startswith('run-'):\n"
        "        raise OSError(errno.EBUSY, 'simulated rmdir busy')\n"
        "    return _orig_rmdir(path) if dir_fd is None else _orig_rmdir(path, dir_fd=dir_fd)\n"
        "def _v_fchown(fd, uid, gid):\n"
        "    return None\n"
        "def _translate(val):\n"
        "    if isinstance(val, str) and (val == _STAGE_BASE or val.startswith(_STAGE_BASE + '/')):\n"
        "        return _VROOT + val\n"
        "    return val\n"
        "def _v_popen(cmd, *a, **kw):\n"
        "    cmd2 = [_translate(x) for x in cmd]\n"
        "    if 'cwd' in kw and kw['cwd'] is not None:\n"
        "        kw = dict(kw)\n"
        "        kw['cwd'] = _translate(kw['cwd'])\n"
        "    return _orig_popen(cmd2, *a, **kw)\n"
        "os.geteuid = lambda: 0\n"
        "os.getegid = lambda: 0\n"
        "os.open = _v_open\n"
        "os.fstat = _v_fstat\n"
        "os.lstat = _v_lstat\n"
        "os.rmdir = _v_rmdir\n"
        "os.fchown = _v_fchown\n"
        "subprocess.Popen = _v_popen\n"
    )

    def _make_vroot(self, td: str) -> pathlib.Path:
        vroot = pathlib.Path(td) / "vroot"
        vroot.mkdir(mode=0o755)
        os.chmod(vroot, 0o755)
        (vroot / "var").mkdir(mode=0o755)
        os.chmod(vroot / "var", 0o755)
        (vroot / "var" / "lib").mkdir(mode=0o755)
        os.chmod(vroot / "var" / "lib", 0o755)
        return vroot

    def _make_tar_gz(self, entries: list[tuple[str, bytes | None, dict[str, Any]]]) -> bytes:
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w|gz", compresslevel=1) as tf:
            for name, payload, attrs in entries:
                ti = tarfile.TarInfo(name=name)
                ti.mode = attrs.get("mode", 0o600 if payload is not None else 0o700)
                ti.type = attrs.get("type", tarfile.REGTYPE if payload is not None else tarfile.DIRTYPE)
                if "linkname" in attrs:
                    ti.linkname = attrs["linkname"]
                if payload is not None:
                    ti.size = len(payload)
                    tf.addfile(ti, io.BytesIO(payload))
                else:
                    tf.addfile(ti)
        return buf.getvalue()

    def _make_bin_dir(self, root: pathlib.Path, extra_size: int = 0) -> pathlib.Path:
        bin_dir = root / "bins"
        bin_dir.mkdir(exist_ok=True)
        for idx, b in enumerate(mod.cds.REQUIRED_BINS):
            payload = (b"#!/bin/sh\nexit 0\n" + (b"A" * extra_size if idx == 0 else b""))
            (bin_dir / b).write_bytes(payload)
        return bin_dir

    def _run_remote_py_virtual(
        self,
        vroot: pathlib.Path,
        tar_bytes: bytes,
        *,
        stage_base: str = mod.DEFAULT_SSH_STAGE_BASE,
        run_name: str | None = None,
        nonce: str | None = None,
        want_evidence: bool = False,
        rel_script: str = "tools/helm-chart-installs/test_helm_chart_installs.py",
        child_extra: list[str] | None = None,
        nonroot_inos: set[int] | None = None,
        nongid0_inos: set[int] | None = None,
        force_cleanup_err: bool = False,
        timeout: float = 15.0,
    ) -> tuple[subprocess.CompletedProcess[bytes], str, str]:
        rname = run_name or mod.make_run_name()
        nc = nonce or mod.make_artifact_nonce()
        env = dict(os.environ)
        env["_RK_TEST_VROOT"] = str(vroot)
        env["_RK_TEST_STAGE_BASE"] = stage_base
        if nonroot_inos:
            env["_RK_TEST_NONROOT_INOS"] = ",".join(str(i) for i in sorted(nonroot_inos))
        if nongid0_inos:
            env["_RK_TEST_NONGID0_INOS"] = ",".join(str(i) for i in sorted(nongid0_inos))
        if force_cleanup_err:
            env["_RK_TEST_FORCE_CLEANUP_ERR"] = "1"
        code = self._VIRTUAL_ROOT_SHIM + "\n" + mod._single_line_python_code(mod._REMOTE_RUN_PY)
        argv = [
            sys.executable,
            "-B",
            "-c",
            code,
            stage_base,
            rname,
            nc,
            "1" if want_evidence else "0",
            rel_script,
            "--",
            *(child_extra or []),
        ]
        proc = subprocess.run(argv, input=tar_bytes, capture_output=True, env=env, timeout=timeout, check=False)
        return proc, rname, nc

    def _simple_pass_script(self) -> bytes:
        return (
            "import json, pathlib, sys\n"
            "args = sys.argv[1:]\n"
            "rep = args[args.index('--report-out') + 1]\n"
            "pathlib.Path(rep).write_text(json.dumps({'status': 'PASS', 'failures': [], 'mode': 'real'}), encoding='utf-8')\n"
            "if '--evidence-out' in args:\n"
            "    ev = args[args.index('--evidence-out') + 1]\n"
            "    pathlib.Path(ev).write_text(json.dumps({'ok': True, 'argv': args}), encoding='utf-8')\n"
            "sys.stderr.write('child-progress-line\\n')\n"
            "sys.stdout.write('child-raw-stdout-without-newline')\n"
        ).encode("utf-8")


class TestR11RootStageSingleSsh(_RemoteStageHelpers, unittest.TestCase):
    """Comprehensive unit tests for the R11 single-process root-owned 0700 SSH
    staging architecture (eliminates all 4 Astra R10 P1s by construction)."""

    def test_r11_non_root_euid_fails_closed(self) -> None:
        if os.geteuid() == 0:
            self.skipTest("test requires non-root euid")
        args = mod.parse_args(["--ssh-host", "example-node", "--helm", "4"])
        rname = mod.make_run_name()
        nonce = mod.make_artifact_nonce()
        cmd_str = mod.remote_run_script(args, run_name=rname, artifact_nonce=nonce, use_sudo=False)
        for opt_env in ({}, {"PYTHONOPTIMIZE": "1"}):
            env = {**os.environ, **opt_env}
            proc = subprocess.run(["sh", "-c", cmd_str], input="", capture_output=True, text=True, env=env, check=False)
            self.assertNotEqual(proc.returncode, 0, opt_env)
            self.assertIn("must run as root (euid=0)", proc.stderr)
            self.assertEqual(proc.stdout.strip(), "")

    def test_r11_ancestor_walk_rejects_symlink_nonroot_group_and_world_writable(self) -> None:
        tar_ok = self._make_tar_gz([
            ("tools/helm-chart-installs/test_helm_chart_installs.py", self._simple_pass_script(), {}),
        ])
        with tempfile.TemporaryDirectory() as td:
            # 1. Valid 0755 root:root / -> var -> lib succeeds.
            vroot = self._make_vroot(td)
            proc, rname, nonce = self._run_remote_py_virtual(vroot, tar_ok)
            self.assertEqual(proc.returncode, 0, proc.stderr.decode("utf-8", "replace"))
            _, arts = mod.extract_framed_artifacts(proc.stdout.decode("utf-8"), nonce)
            self.assertEqual(json.loads(arts["report"].decode("utf-8"))["status"], "PASS")
            base_real = vroot / "var" / "lib" / "rustkube-helm-chart-installs-stage"
            self.assertTrue(base_real.is_dir())
            self.assertEqual(stat.S_IMODE(os.lstat(base_real).st_mode), 0o700)
            self.assertFalse((base_real / rname).exists())

            # 2. Ancestor /var/lib is a symlink -> rejected before mkdir.
            vroot_sym = self._make_vroot(td + "-sym") if False else pathlib.Path(td) / "vroot-sym"
            vroot_sym.mkdir(mode=0o755)
            os.chmod(vroot_sym, 0o755)
            (vroot_sym / "var").mkdir(mode=0o755)
            os.chmod(vroot_sym / "var", 0o755)
            real_target = vroot_sym / "real_lib"
            real_target.mkdir(mode=0o755)
            os.chmod(real_target, 0o755)
            (vroot_sym / "var" / "lib").symlink_to(real_target)
            p_sym, _, _ = self._run_remote_py_virtual(vroot_sym, tar_ok)
            self.assertNotEqual(p_sym.returncode, 0)
            self.assertIn("cannot open stage ancestor", p_sym.stderr.decode("utf-8", "replace"))
            self.assertEqual(list(real_target.iterdir()), [])

            # 3. Ancestor /var/lib is group-writable (0775) -> rejected.
            os.chmod(vroot / "var" / "lib", 0o775)
            p_gw, _, _ = self._run_remote_py_virtual(vroot, tar_ok)
            self.assertNotEqual(p_gw.returncode, 0)
            self.assertIn("group/world-writable", p_gw.stderr.decode("utf-8", "replace"))

            # 4. Ancestor /var/lib is world-writable (0777) -> rejected.
            os.chmod(vroot / "var" / "lib", 0o777)
            p_ww, _, _ = self._run_remote_py_virtual(vroot, tar_ok)
            self.assertNotEqual(p_ww.returncode, 0)
            self.assertIn("group/world-writable", p_ww.stderr.decode("utf-8", "replace"))

            # 5. Ancestor /var/lib is sticky world-writable (01777 like /tmp) -> ALSO rejected!
            os.chmod(vroot / "var" / "lib", 0o1777)
            p_sticky, _, _ = self._run_remote_py_virtual(vroot, tar_ok)
            self.assertNotEqual(p_sticky.returncode, 0)
            self.assertIn("group/world-writable", p_sticky.stderr.decode("utf-8", "replace"))
            os.chmod(vroot / "var" / "lib", 0o755)

            # 6. Ancestor /var/lib owned by non-root uid 1000 -> rejected.
            lib_ino = os.lstat(vroot / "var" / "lib").st_ino
            p_uid, _, _ = self._run_remote_py_virtual(vroot, tar_ok, nonroot_inos={lib_ino})
            self.assertNotEqual(p_uid.returncode, 0)
            self.assertIn("owned by uid 1000, expected 0", p_uid.stderr.decode("utf-8", "replace"))

            # 7. Root / itself group-writable -> rejected.
            os.chmod(vroot, 0o775)
            p_root_gw, _, _ = self._run_remote_py_virtual(vroot, tar_ok)
            self.assertNotEqual(p_root_gw.returncode, 0)
            self.assertIn("group/world-writable", p_root_gw.stderr.decode("utf-8", "replace"))
            os.chmod(vroot, 0o755)

            # 8. Ancestor is a regular file (not dir) -> rejected.
            vroot_f = pathlib.Path(td) / "vroot-file"
            vroot_f.mkdir(mode=0o755)
            os.chmod(vroot_f, 0o755)
            (vroot_f / "var").mkdir(mode=0o755)
            os.chmod(vroot_f / "var", 0o755)
            (vroot_f / "var" / "lib").write_text("not-a-dir", encoding="utf-8")
            p_file, _, _ = self._run_remote_py_virtual(vroot_f, tar_ok)
            self.assertNotEqual(p_file.returncode, 0)
            self.assertIn("cannot open stage ancestor", p_file.stderr.decode("utf-8", "replace"))

    def test_r11_stage_base_owner_group_mode_and_symlink_checks(self) -> None:
        tar_ok = self._make_tar_gz([
            ("tools/helm-chart-installs/test_helm_chart_installs.py", self._simple_pass_script(), {}),
        ])
        with tempfile.TemporaryDirectory() as td:
            vroot = self._make_vroot(td)
            lib_dir = vroot / "var" / "lib"
            base = lib_dir / "rustkube-helm-chart-installs-stage"

            # 1. Pre-existing symlink at stage_base -> rejected.
            target = pathlib.Path(td) / "sym-target"
            target.mkdir(mode=0o700)
            base.symlink_to(target)
            p_sym, _, _ = self._run_remote_py_virtual(vroot, tar_ok)
            self.assertNotEqual(p_sym.returncode, 0)
            self.assertIn("cannot open stage base", p_sym.stderr.decode("utf-8", "replace"))
            self.assertEqual(list(target.iterdir()), [])
            base.unlink()

            # 2. Pre-existing regular file at stage_base -> rejected.
            base.write_text("file", encoding="utf-8")
            p_reg, _, _ = self._run_remote_py_virtual(vroot, tar_ok)
            self.assertNotEqual(p_reg.returncode, 0)
            self.assertIn("cannot open stage base", p_reg.stderr.decode("utf-8", "replace"))
            base.unlink()

            # 3. Pre-existing stage_base with wrong mode (0755, 0750, 0770, 02700, 01700) -> rejected WITHOUT chmod!
            base.mkdir(mode=0o700)
            for bad_mode in (0o755, 0o750, 0o770, 0o2700, 0o1700):
                os.chmod(base, bad_mode)
                actual_before = os.lstat(base).st_mode & 0o7777
                if actual_before == 0o700:
                    continue
                p_mode, _, _ = self._run_remote_py_virtual(vroot, tar_ok)
                self.assertNotEqual(p_mode.returncode, 0, oct(bad_mode))
                self.assertIn("must have mode 0700", p_mode.stderr.decode("utf-8", "replace"))
                self.assertEqual(os.lstat(base).st_mode & 0o7777, actual_before, "must not chmod pre-existing base")
            os.chmod(base, 0o700)

            # 4. Pre-existing stage_base owned by non-root uid=1000 -> rejected.
            base_ino = os.lstat(base).st_ino
            p_uid, _, _ = self._run_remote_py_virtual(vroot, tar_ok, nonroot_inos={base_ino})
            self.assertNotEqual(p_uid.returncode, 0)
            self.assertIn("must be owned by 0:0", p_uid.stderr.decode("utf-8", "replace"))

            # 5. Pre-existing stage_base owned by 0:1000 (gid != 0) -> rejected.
            p_gid, _, _ = self._run_remote_py_virtual(vroot, tar_ok, nongid0_inos={base_ino})
            self.assertNotEqual(p_gid.returncode, 0)
            self.assertIn("must be owned by 0:0", p_gid.stderr.decode("utf-8", "replace"))

            # 6. Pre-existing colliding run-<24hex> -> exclusive mkdir fails closed & preserves existing dir!
            fixed_run = "run-" + "11" * 12
            existing_run = base / fixed_run
            existing_run.mkdir(mode=0o700)
            (existing_run / "sentinel.txt").write_text("keep", encoding="utf-8")
            p_coll, _, _ = self._run_remote_py_virtual(vroot, tar_ok, run_name=fixed_run)
            self.assertNotEqual(p_coll.returncode, 0)
            self.assertIn("cannot create exclusive stage run dir", p_coll.stderr.decode("utf-8", "replace"))
            self.assertTrue((existing_run / "sentinel.txt").exists(), "colliding dir must never be deleted")

            # 7. Valid reuse of base_dir preserves existing sibling run dir!
            p_ok, rname_ok, _ = self._run_remote_py_virtual(vroot, tar_ok)
            self.assertEqual(p_ok.returncode, 0, p_ok.stderr.decode("utf-8", "replace"))
            self.assertFalse((base / rname_ok).exists())
            self.assertTrue((existing_run / "sentinel.txt").exists(), "sibling dir must remain untouched")

            # 8. Newly created stage_base under a setgid 02755 /var/lib clears inherited setgid to exact 0700.
            vroot_sgid = self._make_vroot(td + "-unused") if False else pathlib.Path(td) / "vroot-sgid"
            vroot_sgid.mkdir(mode=0o755)
            os.chmod(vroot_sgid, 0o755)
            (vroot_sgid / "var").mkdir(mode=0o755)
            os.chmod(vroot_sgid / "var", 0o755)
            sgid_lib = vroot_sgid / "var" / "lib"
            sgid_lib.mkdir(mode=0o755)
            os.chmod(sgid_lib, 0o2755)
            p_sgid, rname_sgid, _ = self._run_remote_py_virtual(vroot_sgid, tar_ok)
            self.assertEqual(p_sgid.returncode, 0, p_sgid.stderr.decode("utf-8", "replace"))
            sgid_base = sgid_lib / "rustkube-helm-chart-installs-stage"
            self.assertEqual(os.lstat(sgid_base).st_mode & 0o7777, 0o700)
            self.assertFalse((sgid_base / rname_sgid).exists())

    def test_r11_tar_member_validation_rejects_unsafe_entries(self) -> None:
        bad_cases: list[tuple[str, list[tuple[str, bytes | None, dict[str, Any]]], str]] = [
            ("dotdot_nested", [("tools/../escape.txt", b"x", {})], "unsafe tar member path"),
            ("dotdot_root", [("../escape.txt", b"x", {})], "unsafe tar member path"),
            ("dot_leading", [("./tools/a.py", b"x", {})], "unsafe tar member path"),
            ("dot_mid", [("tools/./a.py", b"x", {})], "unsafe tar member path"),
            ("abs_path", [("/etc/passwd", b"x", {})], "unsafe tar member path"),
            ("abs_tools", [("/tools/a.py", b"x", {})], "unsafe tar member path"),
            ("backslash", [("tools\\a.py", b"x", {})], "unsafe tar member path"),
            ("outside_top_report", [("report.json", b"{}", {})], "outside"),
            ("outside_top_dir", [("evil/a.py", b"x", {})], "outside"),
            ("symlink", [("tools/link", None, {"type": tarfile.SYMTYPE, "linkname": "/etc/passwd"})], "forbidden tar member type"),
            ("hardlink", [("tools/hlink", None, {"type": tarfile.LNKTYPE, "linkname": "tools/a.py"})], "forbidden tar member type"),
            ("fifo", [("tools/pipe", None, {"type": tarfile.FIFOTYPE})], "forbidden tar member type"),
            ("chardev", [("tools/cdev", None, {"type": tarfile.CHRTYPE})], "forbidden tar member type"),
            ("blkdev", [("tools/bdev", None, {"type": tarfile.BLKTYPE})], "forbidden tar member type"),
            ("setuid_file", [("bin/rustkube", b"x", {"mode": 0o4755})], "special mode bits"),
            ("setgid_dir", [("tools/sub/", None, {"mode": 0o2755, "type": tarfile.DIRTYPE})], "special mode bits"),
            ("sticky_file", [("tools/a.py", b"x", {"mode": 0o1644})], "special mode bits"),
            (
                "duplicate_file",
                [("tools/a.py", b"first", {}), ("tools/a.py", b"second", {})],
                "failed extracting stage tar stream",
            ),
        ]
        with tempfile.TemporaryDirectory() as td:
            vroot = self._make_vroot(td)
            base_real = vroot / "var" / "lib" / "rustkube-helm-chart-installs-stage"
            for label, entries, expected_err in bad_cases:
                with self.subTest(case=label):
                    tar_bytes = self._make_tar_gz(entries)
                    proc, rname, _ = self._run_remote_py_virtual(vroot, tar_bytes)
                    self.assertNotEqual(proc.returncode, 0, label)
                    err = proc.stderr.decode("utf-8", "replace")
                    self.assertIn(expected_err, err, (label, err))
                    self.assertFalse((base_real / rname).exists(), f"{label}: run dir must be cleaned up on tar rejection")
            self.assertEqual(list(base_real.iterdir()), [], "zero leaked stage dirs after tar rejections")

    def test_r11_child_process_receives_umask_022_and_strict_stage_modes(self) -> None:
        """Regression test for live-kernel CoreDNS catch: _REMOTE_RUN_PY uses
        umask 0o077 for private staging, then MUST spawn the child harness with
        umask 0o022 so container image rootfs extraction works for non-root UIDs."""
        inspector = (
            "import json, os, pathlib, stat, sys\n"
            "args = sys.argv[1:]\n"
            "rep = pathlib.Path(args[args.index('--report-out') + 1])\n"
            "stage_dir = rep.parent\n"
            "u = os.umask(0)\n"
            "os.umask(u)\n"
            "probe_dir = stage_dir / 'umask-probe-dir'\n"
            "os.mkdir(probe_dir, 0o755)\n"
            "probe_mode = stat.S_IMODE(os.lstat(probe_dir).st_mode)\n"
            "info = {\n"
            "    'status': 'PASS',\n"
            "    'failures': [],\n"
            "    'child_umask': u,\n"
            "    'probe_dir_mode': probe_mode,\n"
            "    'stage_dir_mode': stat.S_IMODE(os.lstat(stage_dir).st_mode),\n"
            "    'bin_file_mode': stat.S_IMODE(os.lstat(stage_dir / 'bin' / 'rustkube').st_mode),\n"
            "    'script_file_mode': stat.S_IMODE(os.lstat(stage_dir / 'tools' / 'helm-chart-installs' / 'test_helm_chart_installs.py').st_mode),\n"
            "    'chart_file_mode': stat.S_IMODE(os.lstat(stage_dir / 'chart' / 'Chart.yaml').st_mode),\n"
            "    'dont_write_bytecode': sys.dont_write_bytecode,\n"
            "    'env_pythondontwritebytecode': os.environ.get('PYTHONDONTWRITEBYTECODE'),\n"
            "}\n"
            "rep.write_text(json.dumps(info), encoding='utf-8')\n"
        ).encode("utf-8")
        tar_bytes = self._make_tar_gz([
            ("tools/helm-chart-installs/test_helm_chart_installs.py", inspector, {"mode": 0o755}),
            ("bin/rustkube", b"#!/bin/sh\nexit 0\n", {"mode": 0o755}),
            ("chart/Chart.yaml", b"name: test\n", {"mode": 0o644}),
        ])
        with tempfile.TemporaryDirectory() as td:
            vroot = self._make_vroot(td)
            proc, rname, nonce = self._run_remote_py_virtual(vroot, tar_bytes)
            self.assertEqual(proc.returncode, 0, proc.stderr.decode("utf-8", "replace"))
            _, arts = mod.extract_framed_artifacts(proc.stdout.decode("utf-8"), nonce)
            info = json.loads(arts["report"].decode("utf-8"))
            self.assertEqual(info["child_umask"], 0o022, "child MUST receive umask 0o022 (NOT 0o077)")
            self.assertEqual(info["probe_dir_mode"], 0o755, "dirs created by child with 0755 must stay 0755 for non-root containers")
            self.assertEqual(info["stage_dir_mode"], 0o700)
            self.assertEqual(info["bin_file_mode"], 0o700)
            self.assertEqual(info["script_file_mode"], 0o600)
            self.assertEqual(info["chart_file_mode"], 0o600)
            self.assertIs(info["dont_write_bytecode"], True)
            self.assertEqual(info["env_pythondontwritebytecode"], "1")
            self.assertFalse((vroot / "var" / "lib" / "rustkube-helm-chart-installs-stage" / rname).exists())

    def test_r11_single_ssh_framed_report_and_evidence_on_pass_and_nonzero_exit(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            vroot = self._make_vroot(td)
            bin_dir = self._make_bin_dir(root)
            ssh_cfg = root / "ssh_cfg"
            ssh_cfg.write_text("Host example-node\n  HostName 127.0.0.1\n", encoding="utf-8")
            base_real = vroot / "var" / "lib" / "rustkube-helm-chart-installs-stage"
            base_real.mkdir(mode=0o700)
            (base_real / "keep-sibling").mkdir(mode=0o700)
            real_popen = subprocess.Popen

            def make_ssh_interceptor(script_bytes: bytes, calls_out: list[list[str]]) -> Any:
                def fake_popen(argv: list[str], **kw: Any) -> subprocess.Popen[Any]:
                    calls_out.append(argv)
                    remote_cmd = argv[-1]
                    # Parse out the arguments passed to `_REMOTE_RUN_PY` after `-c <code>`.
                    tokens = shlex.split(remote_cmd)
                    c_idx = tokens.index("-c")
                    py_args = tokens[c_idx + 2 :]
                    env = dict(os.environ)
                    env["_RK_TEST_VROOT"] = str(vroot)
                    env["_RK_TEST_STAGE_BASE"] = mod.DEFAULT_SSH_STAGE_BASE
                    code = self._VIRTUAL_ROOT_SHIM + "\n" + mod._single_line_python_code(mod._REMOTE_RUN_PY)
                    return real_popen([sys.executable, "-B", "-c", code, *py_args], env=env, **kw)

                return fake_popen

            def make_tar_with_script(script_bytes: bytes) -> Any:
                def fake_stream(fileobj: Any, _bin_dir: pathlib.Path | None = None) -> None:
                    fileobj.write(
                        self._make_tar_gz([
                            ("tools/helm-chart-installs/test_helm_chart_installs.py", script_bytes, {}),
                            ("bin/rustkube", b"#!/bin/sh\nexit 0\n", {"mode": 0o700}),
                        ])
                    )

                return fake_stream

            # Subcase A: PASS with --keep-workdir, --work-dir, --ssh-config, --report-out, --evidence-out (1 SSH call!).
            rep_out = root / "report-pass.json"
            ev_out = root / "evidence-pass.json"
            args_pass = mod.parse_args([
                "--ssh-host", "example-node",
                "--ssh-config", str(ssh_cfg),
                "--bin-dir", str(bin_dir),
                "--work-dir", "/tmp/custom-work",
                "--keep-workdir",
                "--report-out", str(rep_out),
                "--evidence-out", str(ev_out),
            ])
            calls_a: list[list[str]] = []
            stderr_buf = io.StringIO()
            with (
                mock.patch.object(mod, "stream_stage_tar", side_effect=make_tar_with_script(self._simple_pass_script())),
                mock.patch.object(subprocess, "Popen", side_effect=make_ssh_interceptor(self._simple_pass_script(), calls_a)),
                mock.patch.object(sys, "stderr", stderr_buf),
            ):
                report_a = mod.run_remote(args_pass)
            self.assertEqual(len(calls_a), 1, "MUST use exactly ONE SSH command (zero second SSH/scp call)")
            self.assertIn("-F", calls_a[0])
            self.assertIn(str(ssh_cfg), calls_a[0])
            self.assertIn("BatchMode=yes", calls_a[0])
            self.assertTrue(calls_a[0][-1].startswith("sudo -n env PYTHONDONTWRITEBYTECODE=1 python3 -I -B -c "))
            self.assertEqual(report_a["status"], "PASS")
            self.assertIs(report_a["teardown"]["remote_staging_cleanup"]["ok"], True)
            self.assertIn("child-progress-line", stderr_buf.getvalue())
            self.assertTrue(rep_out.is_file())
            self.assertEqual(json.loads(rep_out.read_text(encoding="utf-8"))["status"], "PASS")
            self.assertTrue(ev_out.is_file())
            ev_data = json.loads(ev_out.read_text(encoding="utf-8"))
            self.assertIn("--keep-workdir", ev_data["argv"])
            self.assertIn("/tmp/custom-work", ev_data["argv"])
            # Even with --keep-workdir, internal root stage dir MUST be cleaned up, preserving only sibling!
            self.assertEqual([p.name for p in base_real.iterdir()], ["keep-sibling"])

            # Subcase B: Non-zero child exit (rc=1) that still wrote report.json + evidence.json!
            fail_script = (
                "import json, pathlib, sys\n"
                "args = sys.argv[1:]\n"
                "pathlib.Path(args[args.index('--report-out') + 1]).write_text("
                "json.dumps({'status': 'FAIL', 'failures': ['helm check failed'], 'mode': 'real'}), encoding='utf-8')\n"
                "pathlib.Path(args[args.index('--evidence-out') + 1]).write_text(json.dumps({'failed': True}), encoding='utf-8')\n"
                "raise SystemExit(1)\n"
            ).encode("utf-8")
            rep_fail = root / "report-fail.json"
            ev_fail = root / "evidence-fail.json"
            args_fail = mod.parse_args([
                "--ssh-host", "example-node",
                "--bin-dir", str(bin_dir),
                "--report-out", str(rep_fail),
                "--evidence-out", str(ev_fail),
            ])
            calls_b: list[list[str]] = []
            with (
                mock.patch.object(mod, "stream_stage_tar", side_effect=make_tar_with_script(fail_script)),
                mock.patch.object(subprocess, "Popen", side_effect=make_ssh_interceptor(fail_script, calls_b)),
            ):
                report_b = mod.run_remote(args_fail)
            self.assertEqual(len(calls_b), 1)
            self.assertEqual(report_b["status"], "FAIL")
            self.assertIn("helm check failed", report_b["failures"])
            self.assertTrue(rep_fail.is_file())
            self.assertEqual(json.loads(ev_fail.read_text(encoding="utf-8")), {"failed": True})
            self.assertEqual([p.name for p in base_real.iterdir()], ["keep-sibling"])

            # Subcase C: Child exits non-zero (rc=2) while report.json lies and claims PASS -> flipped to FAIL!
            lying_script = (
                "import json, pathlib, sys\n"
                "args = sys.argv[1:]\n"
                "pathlib.Path(args[args.index('--report-out') + 1]).write_text("
                "json.dumps({'status': 'PASS', 'failures': [], 'mode': 'real'}), encoding='utf-8')\n"
                "raise SystemExit(2)\n"
            ).encode("utf-8")
            args_lie = mod.parse_args(["--ssh-host", "example-node", "--bin-dir", str(bin_dir)])
            calls_c: list[list[str]] = []
            with (
                mock.patch.object(mod, "stream_stage_tar", side_effect=make_tar_with_script(lying_script)),
                mock.patch.object(subprocess, "Popen", side_effect=make_ssh_interceptor(lying_script, calls_c)),
            ):
                report_c = mod.run_remote(args_lie)
            self.assertEqual(report_c["status"], "FAIL")
            self.assertTrue(any("contradicts" in f for f in report_c["failures"]), report_c["failures"])
            self.assertEqual([p.name for p in base_real.iterdir()], ["keep-sibling"])

            # Subcase D: Child crashes before writing report.json -> VerificationError + stage dir cleaned!
            crash_script = b"import sys\nsys.stderr.write('boom-before-report\\n')\nraise SystemExit(3)\n"
            calls_d: list[list[str]] = []
            with (
                mock.patch.object(mod, "stream_stage_tar", side_effect=make_tar_with_script(crash_script)),
                mock.patch.object(subprocess, "Popen", side_effect=make_ssh_interceptor(crash_script, calls_d)),
                self.assertRaisesRegex(mod.VerificationError, r"(?s)produced no JSON report.*boom-before-report"),
            ):
                mod.run_remote(args_lie)
            self.assertEqual([p.name for p in base_real.iterdir()], ["keep-sibling"])

    def test_r11_framed_artifact_parser_rejects_forgery_duplication_and_truncation(self) -> None:
        nonce = "0123456789abcdef0123456789abcdef"
        wrong_nonce = "fedcba9876543210fedcba9876543210"
        b64_ok = base64.b64encode(b'{"status":"PASS"}').decode("ascii")

        # 1. Forged frame with wrong nonce is ignored (never accepted into artifacts).
        forged = (
            f"hello\n__RK_HELM_ARTIFACT_BEGIN_{wrong_nonce}_report__\n"
            f"{b64_ok}\n__RK_HELM_ARTIFACT_END_{wrong_nonce}_report__\n"
        )
        kept, arts = mod.extract_framed_artifacts(forged, nonce)
        self.assertEqual(arts, {})
        self.assertIn("hello", kept)

        # 2. Valid frame after stdout without trailing newline strips cleanly.
        valid = (
            f"raw-output\n__RK_HELM_ARTIFACT_BEGIN_{nonce}_report__\n"
            f"{b64_ok}\n__RK_HELM_ARTIFACT_END_{nonce}_report__\n"
        )
        kept2, arts2 = mod.extract_framed_artifacts(valid, nonce)
        self.assertEqual(kept2, "raw-output\n")
        self.assertEqual(arts2["report"], b'{"status":"PASS"}')

        # 3. Duplicate frame rejected.
        dup = valid + f"__RK_HELM_ARTIFACT_BEGIN_{nonce}_report__\n{b64_ok}\n__RK_HELM_ARTIFACT_END_{nonce}_report__\n"
        with self.assertRaisesRegex(mod.VerificationError, "duplicate artifact frame"):
            mod.extract_framed_artifacts(dup, nonce)

        # 4. Nested frame rejected.
        nested = (
            f"__RK_HELM_ARTIFACT_BEGIN_{nonce}_report__\n"
            f"__RK_HELM_ARTIFACT_BEGIN_{nonce}_meta__\n"
            f"__RK_HELM_ARTIFACT_END_{nonce}_meta__\n"
            f"__RK_HELM_ARTIFACT_END_{nonce}_report__\n"
        )
        with self.assertRaisesRegex(mod.VerificationError, "nested artifact frame"):
            mod.extract_framed_artifacts(nested, nonce)

        # 5. Unterminated frame rejected.
        trunc = f"__RK_HELM_ARTIFACT_BEGIN_{nonce}_report__\n{b64_ok}\n"
        with self.assertRaisesRegex(mod.VerificationError, "unterminated artifact frame"):
            mod.extract_framed_artifacts(trunc, nonce)

        # 6. Unexpected END or mismatched END rejected.
        with self.assertRaisesRegex(mod.VerificationError, "unexpected artifact frame end"):
            mod.extract_framed_artifacts(f"__RK_HELM_ARTIFACT_END_{nonce}_report__\n", nonce)
        mismatch = f"__RK_HELM_ARTIFACT_BEGIN_{nonce}_report__\n{b64_ok}\n__RK_HELM_ARTIFACT_END_{nonce}_meta__\n"
        with self.assertRaisesRegex(mod.VerificationError, "mismatched artifact frame end"):
            mod.extract_framed_artifacts(mismatch, nonce)

        # 7. Inline malformed marker containing real nonce rejected.
        with self.assertRaisesRegex(mod.VerificationError, "malformed artifact frame marker"):
            mod.extract_framed_artifacts(f"junk__RK_HELM_ARTIFACT_BEGIN_{nonce}_report__\n", nonce)

        # 8. Unknown artifact kind rejected.
        with self.assertRaisesRegex(mod.VerificationError, "unknown artifact frame kind"):
            mod.extract_framed_artifacts(
                f"__RK_HELM_ARTIFACT_BEGIN_{nonce}_evil__\n{b64_ok}\n__RK_HELM_ARTIFACT_END_{nonce}_evil__\n",
                nonce,
            )

        # 9. Invalid base64 payload rejected.
        with self.assertRaisesRegex(mod.VerificationError, "invalid base64 payload"):
            mod.extract_framed_artifacts(
                f"__RK_HELM_ARTIFACT_BEGIN_{nonce}_report__\n!!!not-base64!!!\n__RK_HELM_ARTIFACT_END_{nonce}_report__\n",
                nonce,
            )

    def test_r11_signal_and_exception_cleanup_kills_child_pg_and_removes_only_run_dir(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            vroot = self._make_vroot(td)
            base_real = vroot / "var" / "lib" / "rustkube-helm-chart-installs-stage"
            base_real.mkdir(mode=0o700)
            sibling = base_real / "run-000000000000000000000000"
            sibling.mkdir(mode=0o700)
            (sibling / "stay.txt").write_text("sibling-intact", encoding="utf-8")
            outside_sentinel = root / "outside-sentinel.txt"
            outside_sentinel.write_text("do-not-delete", encoding="utf-8")

            # Test both SIGTERM and SIGHUP killing child + grandchild process group and cleaning up run dir!
            for sig in (signal.SIGTERM, signal.SIGHUP):
                with self.subTest(sig=sig.name):
                    ready_file = root / f"ready-{sig.name}.json"
                    sleeper = (
                        "import json, os, pathlib, subprocess, sys, time\n"
                        "args = sys.argv[1:]\n"
                        "stage_dir = pathlib.Path(args[args.index('--report-out') + 1]).parent\n"
                        "(stage_dir / 'nested' / 'deep').mkdir(parents=True)\n"
                        "(stage_dir / 'nested' / 'deep' / 'f.txt').write_text('x', encoding='utf-8')\n"
                        f"(stage_dir / 'escape-link').symlink_to({str(outside_sentinel)!r})\n"
                        "gc = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])\n"
                        f"pathlib.Path({str(ready_file)!r}).write_text(json.dumps({{'child': os.getpid(), 'grandchild': gc.pid}}), encoding='utf-8')\n"
                        "time.sleep(60)\n"
                    ).encode("utf-8")
                    tar_bytes = self._make_tar_gz([
                        ("tools/helm-chart-installs/test_helm_chart_installs.py", sleeper, {}),
                    ])
                    rname = mod.make_run_name()
                    nonce = mod.make_artifact_nonce()
                    env = dict(os.environ)
                    env["_RK_TEST_VROOT"] = str(vroot)
                    env["_RK_TEST_STAGE_BASE"] = mod.DEFAULT_SSH_STAGE_BASE
                    code = self._VIRTUAL_ROOT_SHIM + "\n" + mod._single_line_python_code(mod._REMOTE_RUN_PY)
                    proc = subprocess.Popen(
                        [
                            sys.executable, "-B", "-c", code,
                            mod.DEFAULT_SSH_STAGE_BASE, rname, nonce, "0",
                            "tools/helm-chart-installs/test_helm_chart_installs.py", "--",
                        ],
                        stdin=subprocess.PIPE,
                        stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE,
                        env=env,
                    )
                    assert proc.stdin is not None
                    proc.stdin.write(tar_bytes)
                    proc.stdin.close()

                    deadline = time.monotonic() + 10.0
                    while not ready_file.is_file() and time.monotonic() < deadline:
                        time.sleep(0.05)
                    self.assertTrue(ready_file.is_file(), "child never signaled ready")
                    pids = json.loads(ready_file.read_text(encoding="utf-8"))
                    self.assertTrue((base_real / rname).is_dir())

                    proc.send_signal(sig)
                    proc.wait(timeout=10.0)
                    if proc.stdout:
                        proc.stdout.close()
                    if proc.stderr:
                        proc.stderr.close()

                    self.assertEqual(proc.returncode, 128 + int(sig))
                    self.assertFalse((base_real / rname).exists(), "run dir must be removed in finally on signal")
                    self.assertTrue((sibling / "stay.txt").exists(), "sibling dir must remain intact")
                    self.assertTrue(outside_sentinel.exists(), "symlink target outside stage must NOT be touched")
                    # Both child and grandchild in process group must be gone.
                    for role, pid in pids.items():
                        for _ in range(40):
                            try:
                                os.kill(pid, 0)
                            except ProcessLookupError:
                                break
                            time.sleep(0.05)
                        else:
                            self.fail(f"{role} pid {pid} survived {sig.name}")

            # Also verify forced cleanup error in finally: returns rc=1, cleanup_ok=False, and stage report preserved.
            tar_ok = self._make_tar_gz([
                ("tools/helm-chart-installs/test_helm_chart_installs.py", self._simple_pass_script(), {}),
            ])
            p_err, rname_err, nonce_err = self._run_remote_py_virtual(vroot, tar_ok, force_cleanup_err=True)
            self.assertEqual(p_err.returncode, 1)
            _, arts_err = mod.extract_framed_artifacts(p_err.stdout.decode("utf-8"), nonce_err)
            meta_err = json.loads(arts_err["meta"].decode("utf-8"))
            self.assertEqual(meta_err["child_rc"], 0)
            self.assertIs(meta_err["cleanup_ok"], False)
            self.assertIn("simulated rmdir busy", meta_err["cleanup_error"])

    def test_r11_concurrent_large_tar_and_noisy_stdout_stderr_no_deadlock(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            vroot = self._make_vroot(td)
            # > 4 MiB incompressible-ish payload (exceeds 64 KiB pipe buffer by >64x!)
            bin_dir = root / "big-bins"
            bin_dir.mkdir()
            for idx, b in enumerate(mod.cds.REQUIRED_BINS):
                data = os.urandom(2 * 1024 * 1024) if idx == 0 else b"#!/bin/sh\nexit 0\n"
                (bin_dir / b).write_bytes(data)

            args = mod.parse_args(["--ssh-host", "example-node", "--bin-dir", str(bin_dir)])
            rname = mod.make_run_name()
            nonce = mod.make_artifact_nonce()
            real_popen = subprocess.Popen

            # Subcase 1: Remote prints >512 KiB to BOTH stdout and stderr WHILE draining >2 MiB tar from stdin!
            noisy_remote = (
                "import base64, json, sys\n"
                f"nonce = {nonce!r}\n"
                "for _ in range(64):\n"
                "    sys.stdout.write('O' * 8192 + '\\n')\n"
                "    sys.stderr.write('E' * 8192 + '\\n')\n"
                "sys.stdout.flush()\n"
                "sys.stderr.flush()\n"
                "total = 0\n"
                "while True:\n"
                "    chunk = sys.stdin.buffer.read(65536)\n"
                "    if not chunk:\n"
                "        break\n"
                "    total += len(chunk)\n"
                "meta = json.dumps({'child_rc': 0, 'cleanup_ok': True, 'cleanup_error': None, 'stage_path': '/var/lib/rustkube-helm-chart-installs-stage/run-x'}).encode()\n"
                "rep = json.dumps({'status': 'PASS', 'failures': [], 'mode': 'real', 'bytes_read': total}).encode()\n"
                "sys.stdout.write(f'\\n__RK_HELM_ARTIFACT_BEGIN_{nonce}_meta__\\n{base64.b64encode(meta).decode()}\\n__RK_HELM_ARTIFACT_END_{nonce}_meta__\\n')\n"
                "sys.stdout.write(f'\\n__RK_HELM_ARTIFACT_BEGIN_{nonce}_report__\\n{base64.b64encode(rep).decode()}\\n__RK_HELM_ARTIFACT_END_{nonce}_report__\\n')\n"
                "sys.stdout.flush()\n"
            )

            def fake_noisy_popen(argv: list[str], **kw: Any) -> subprocess.Popen[Any]:
                return real_popen([sys.executable, "-B", "-c", noisy_remote], **kw)

            t0 = time.monotonic()
            with (
                mock.patch.object(mod, "make_run_name", return_value=rname),
                mock.patch.object(mod, "make_artifact_nonce", return_value=nonce),
                mock.patch.object(subprocess, "Popen", side_effect=fake_noisy_popen),
                mock.patch.object(sys, "stderr", io.StringIO()),
            ):
                report = mod.run_remote(args)
            elapsed = time.monotonic() - t0
            self.assertEqual(report["status"], "PASS")
            self.assertGreater(report["bytes_read"], 1024 * 1024)
            self.assertLess(elapsed, 15.0, "concurrent stdin/stdout/stderr streaming must not deadlock")

            # Subcase 2: Remote exits immediately without reading stdin while sender streams >2 MiB -> no BrokenPipeError crash!
            early_fail = "import sys; sys.stderr.write('sudo: a password is required\\n'); raise SystemExit(1)"

            def fake_early_fail_popen(argv: list[str], **kw: Any) -> subprocess.Popen[Any]:
                return real_popen([sys.executable, "-B", "-c", early_fail], **kw)

            with (
                mock.patch.object(subprocess, "Popen", side_effect=fake_early_fail_popen),
                mock.patch.object(sys, "stderr", io.StringIO()),
                self.assertRaisesRegex(mod.VerificationError, "sudo: a password is required"),
            ):
                mod.run_remote(args)

    def test_r11_no_local_recovery_notes_created_on_ssh_failures(self) -> None:
        tmp_dir = pathlib.Path(tempfile.gettempdir())
        before = set(tmp_dir.glob(f"{mod.RECOVERY_NOTE_PREFIX}*"))
        with tempfile.TemporaryDirectory() as td:
            bin_dir = self._make_bin_dir(pathlib.Path(td))
            args = mod.parse_args(["--ssh-host", "example-node", "--bin-dir", str(bin_dir)])
            with (
                mock.patch.object(subprocess, "Popen", side_effect=OSError("ssh binary missing")),
                self.assertRaisesRegex(mod.VerificationError, "failed to invoke ssh"),
            ):
                mod.run_remote(args)
        after = set(tmp_dir.glob(f"{mod.RECOVERY_NOTE_PREFIX}*"))
        self.assertEqual(after - before, set(), "SSH mode must NEVER create local /tmp recovery notes")


class TestR12AstraP1Blockers(_RemoteStageHelpers, unittest.TestCase):
    """Fail-before regression tests for all 5 Astra R11 P1 blockers plus the
    QEMU virtio-net paced SSH tar writer."""

    def test_r12_p1_1_stage_dev_mismatch_fails_closed_without_purge_or_rmdir(self) -> None:
        """P1-1: If stage_fd fails st_dev (or uid/mode) verification, finally:
        MUST NOT call purge_dir_fd (listdir/unlink) or rmdir on the rejected dir."""
        tar_ok = self._make_tar_gz([
            ("tools/helm-chart-installs/test_helm_chart_installs.py", self._simple_pass_script(), {}),
        ])
        for case, bad_kind in (("dev_mismatch", "dev"), ("nonroot_uid", "uid"), ("bad_mode", "mode")):
            with self.subTest(case=case), tempfile.TemporaryDirectory() as td:
                vroot = self._make_vroot(td)
                base_real = vroot / "var" / "lib" / "rustkube-helm-chart-installs-stage"
                base_real.mkdir(mode=0o700)
                rname = mod.make_run_name()
                nonce = mod.make_artifact_nonce()
                ops_log = pathlib.Path(td) / f"ops-{case}.json"

                # Shim: right after mkdir(run-*), plant a sentinel file inside the
                # directory and report a mismatched st_dev / uid / mode on fstat(stage_fd).
                # Record any listdir/unlink/rmdir/fchown calls targeting the rejected dir.
                extra_shim = (
                    "import json as _r12_json\n"
                    f"_R12_BAD_KIND = {bad_kind!r}\n"
                    f"_R12_RUN_NAME = {rname!r}\n"
                    f"_R12_OPS_LOG = {str(ops_log)!r}\n"
                    "_r12_ops = {'listdir': 0, 'unlink': 0, 'rmdir': 0, 'fchown': 0}\n"
                    "_r12_stage_ino = [None]\n"
                    "_r12_orig_mkdir = os.mkdir\n"
                    "_r12_orig_listdir = os.listdir\n"
                    "_r12_orig_unlink = os.unlink\n"
                    "_r12_orig_rmdir2 = os.rmdir\n"
                    "_r12_orig_fchown2 = os.fchown\n"
                    "_r12_orig_fstat2 = os.fstat\n"
                    "def _r12_flush():\n"
                    "    with open(_R12_OPS_LOG, 'w', encoding='utf-8') as _fh:\n"
                    "        _r12_json.dump(_r12_ops, _fh)\n"
                    "def _r12_mkdir(path, mode=0o777, *, dir_fd=None):\n"
                    "    res = _r12_orig_mkdir(path, mode, dir_fd=dir_fd)\n"
                    "    if path == _R12_RUN_NAME and dir_fd is not None:\n"
                    "        _st = _orig_lstat(path, dir_fd=dir_fd)\n"
                    "        _r12_stage_ino[0] = _st.st_ino\n"
                    "        _sfd = _orig_open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=dir_fd)\n"
                    "        try:\n"
                    "            _ffd = _orig_open('foreign-sentinel.txt', os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=_sfd)\n"
                    "            os.write(_ffd, b'keep-foreign-fs')\n"
                    "            os.close(_ffd)\n"
                    "        finally:\n"
                    "            os.close(_sfd)\n"
                    "        _r12_flush()\n"
                    "    return res\n"
                    "def _r12_fstat(fd):\n"
                    "    st = _r12_orig_fstat2(fd)\n"
                    "    if _r12_stage_ino[0] is not None and st.st_ino == _r12_stage_ino[0]:\n"
                    "        dev = st.st_dev + 999 if _R12_BAD_KIND == 'dev' else st.st_dev\n"
                    "        uid = 1000 if _R12_BAD_KIND == 'uid' else st.st_uid\n"
                    "        mode = (st.st_mode & ~0o7777) | 0o755 if _R12_BAD_KIND == 'mode' else st.st_mode\n"
                    "        return os.stat_result((mode, st.st_ino, dev, st.st_nlink, uid, st.st_gid, st.st_size, st.st_atime, st.st_mtime, st.st_ctime))\n"
                    "    return st\n"
                    "def _r12_listdir(path='.'):\n"
                    "    if isinstance(path, int) and _r12_stage_ino[0] is not None and _orig_fstat(path).st_ino == _r12_stage_ino[0]:\n"
                    "        _r12_ops['listdir'] += 1\n"
                    "        _r12_flush()\n"
                    "    return _r12_orig_listdir(path)\n"
                    "def _r12_unlink(path, *, dir_fd=None):\n"
                    "    _r12_ops['unlink'] += 1\n"
                    "    _r12_flush()\n"
                    "    return _r12_orig_unlink(path, dir_fd=dir_fd)\n"
                    "def _r12_rmdir(path, *, dir_fd=None):\n"
                    "    if path == _R12_RUN_NAME:\n"
                    "        _r12_ops['rmdir'] += 1\n"
                    "        _r12_flush()\n"
                    "    return _r12_orig_rmdir2(path, dir_fd=dir_fd)\n"
                    "def _r12_fchown(fd, uid, gid):\n"
                    "    if _r12_stage_ino[0] is not None and _orig_fstat(fd).st_ino == _r12_stage_ino[0]:\n"
                    "        _r12_ops['fchown'] += 1\n"
                    "        _r12_flush()\n"
                    "    return _r12_orig_fchown2(fd, uid, gid)\n"
                    "os.mkdir = _r12_mkdir\n"
                    "os.fstat = _r12_fstat\n"
                    "os.listdir = _r12_listdir\n"
                    "os.unlink = _r12_unlink\n"
                    "os.rmdir = _r12_rmdir\n"
                    "os.fchown = _r12_fchown\n"
                )
                env = dict(os.environ)
                env["_RK_TEST_VROOT"] = str(vroot)
                env["_RK_TEST_STAGE_BASE"] = mod.DEFAULT_SSH_STAGE_BASE
                code = self._VIRTUAL_ROOT_SHIM + "\n" + extra_shim + "\n" + mod._single_line_python_code(mod._REMOTE_RUN_PY)
                proc = subprocess.run(
                    [
                        sys.executable, "-I", "-B", "-c", code,
                        mod.DEFAULT_SSH_STAGE_BASE, rname, nonce, "0",
                        "tools/helm-chart-installs/test_helm_chart_installs.py", "--",
                    ],
                    input=tar_ok,
                    capture_output=True,
                    env=env,
                    timeout=15.0,
                    check=False,
                )
                self.assertNotEqual(proc.returncode, 0)
                stderr_txt = proc.stderr.decode("utf-8", "replace")
                expected_msg = {
                    "dev": "crossed filesystem boundary",
                    "uid": "owned by uid 1000",
                    "mode": "must have mode 0700",
                }[bad_kind]
                self.assertIn(expected_msg, stderr_txt)
                ops = json.loads(ops_log.read_text(encoding="utf-8"))
                self.assertEqual(ops["listdir"], 0, f"{case}: purge_dir_fd must NOT inspect rejected dir")
                self.assertEqual(ops["unlink"], 0, f"{case}: purge_dir_fd must NOT unlink inside rejected dir")
                self.assertEqual(ops["rmdir"], 0, f"{case}: finally must NOT rmdir rejected dir")
                self.assertEqual(ops["fchown"], 0, f"{case}: must NOT fchown rejected dir")
                # Rejected directory and its foreign sentinel MUST remain untouched.
                sentinel = base_real / rname / "foreign-sentinel.txt"
                self.assertTrue(sentinel.is_file(), f"{case}: foreign-sentinel.txt was deleted!")
                self.assertEqual(sentinel.read_bytes(), b"keep-foreign-fs")

    def test_r12_p1_2_signal_during_mkdir_still_cleans_up_run_dir(self) -> None:
        """P1-2a: A signal delivered right after os.mkdir (inside acquisition)
        MUST NOT leak the newly created run-<24hex> directory."""
        tar_ok = self._make_tar_gz([
            ("tools/helm-chart-installs/test_helm_chart_installs.py", self._simple_pass_script(), {}),
        ])
        with tempfile.TemporaryDirectory() as td:
            vroot = self._make_vroot(td)
            base_real = vroot / "var" / "lib" / "rustkube-helm-chart-installs-stage"
            base_real.mkdir(mode=0o700)
            sibling = base_real / "run-111111111111111111111111"
            sibling.mkdir(mode=0o700)
            (sibling / "keep.txt").write_text("intact", encoding="utf-8")

            rname = mod.make_run_name()
            nonce = mod.make_artifact_nonce()
            sig_shim = (
                "import signal as _r12_signal\n"
                f"_R12_RUN_NAME = {rname!r}\n"
                "_r12_orig_mkdir = os.mkdir\n"
                "def _r12_sig_mkdir(path, mode=0o777, *, dir_fd=None):\n"
                "    res = _r12_orig_mkdir(path, mode, dir_fd=dir_fd)\n"
                "    if path == _R12_RUN_NAME:\n"
                "        os.kill(os.getpid(), _r12_signal.SIGTERM)\n"
                "    return res\n"
                "os.mkdir = _r12_sig_mkdir\n"
            )
            env = dict(os.environ)
            env["_RK_TEST_VROOT"] = str(vroot)
            env["_RK_TEST_STAGE_BASE"] = mod.DEFAULT_SSH_STAGE_BASE
            code = self._VIRTUAL_ROOT_SHIM + "\n" + sig_shim + "\n" + mod._single_line_python_code(mod._REMOTE_RUN_PY)
            proc = subprocess.run(
                [
                    sys.executable, "-I", "-B", "-c", code,
                    mod.DEFAULT_SSH_STAGE_BASE, rname, nonce, "0",
                    "tools/helm-chart-installs/test_helm_chart_installs.py", "--",
                ],
                input=tar_ok,
                capture_output=True,
                env=env,
                timeout=15.0,
                check=False,
            )
            self.assertEqual(proc.returncode, 128 + int(signal.SIGTERM), proc.stderr.decode("utf-8", "replace"))
            self.assertFalse((base_real / rname).exists(), "run dir created right before SIGTERM MUST be cleaned up")
            self.assertTrue((sibling / "keep.txt").is_file(), "sibling dir must remain intact")

    def test_r12_p1_2_signal_during_popen_terminates_and_reaps_child_before_stage_purge(self) -> None:
        """P1-2b: A signal delivered right after subprocess.Popen spawns the child
        MUST still terminate and reap the child process group BEFORE purging stage_fd."""
        with tempfile.TemporaryDirectory() as td:
            vroot = self._make_vroot(td)
            base_real = vroot / "var" / "lib" / "rustkube-helm-chart-installs-stage"
            base_real.mkdir(mode=0o700)
            rname = mod.make_run_name()
            nonce = mod.make_artifact_nonce()
            record_file = pathlib.Path(td) / "popen-record.json"

            sleeper = b"import time\ntime.sleep(60)\n"
            tar_bytes = self._make_tar_gz([
                ("tools/helm-chart-installs/test_helm_chart_installs.py", sleeper, {}),
            ])
            sig_shim = (
                "import json as _r12_json, signal as _r12_signal\n"
                f"_R12_RUN_NAME = {rname!r}\n"
                f"_R12_REC = {str(record_file)!r}\n"
                "_r12_state = {'child_pid': None, 'pg_alive_at_rmdir': None, 'rmdir_called': False}\n"
                "_r12_orig_popen = subprocess.Popen\n"
                "_r12_orig_rmdir = os.rmdir\n"
                "def _r12_write_state():\n"
                "    with open(_R12_REC, 'w', encoding='utf-8') as _fh:\n"
                "        _r12_json.dump(_r12_state, _fh)\n"
                "def _r12_sig_popen(cmd, *a, **kw):\n"
                "    p = _r12_orig_popen(cmd, *a, **kw)\n"
                "    _r12_state['child_pid'] = p.pid\n"
                "    _r12_write_state()\n"
                "    os.kill(os.getpid(), _r12_signal.SIGTERM)\n"
                "    return p\n"
                "def _r12_rec_rmdir(path, *, dir_fd=None):\n"
                "    if path == _R12_RUN_NAME and _r12_state['child_pid'] is not None:\n"
                "        _r12_state['rmdir_called'] = True\n"
                "        try:\n"
                "            os.killpg(_r12_state['child_pid'], 0)\n"
                "            _r12_state['pg_alive_at_rmdir'] = True\n"
                "        except ProcessLookupError:\n"
                "            _r12_state['pg_alive_at_rmdir'] = False\n"
                "        _r12_write_state()\n"
                "    return _r12_orig_rmdir(path, dir_fd=dir_fd)\n"
                "subprocess.Popen = _r12_sig_popen\n"
                "os.rmdir = _r12_rec_rmdir\n"
            )
            env = dict(os.environ)
            env["_RK_TEST_VROOT"] = str(vroot)
            env["_RK_TEST_STAGE_BASE"] = mod.DEFAULT_SSH_STAGE_BASE
            env["RK_HELM_CHILD_PG_GRACE_S"] = "0.5"
            code = self._VIRTUAL_ROOT_SHIM + "\n" + sig_shim + "\n" + mod._single_line_python_code(mod._REMOTE_RUN_PY)
            proc = subprocess.run(
                [
                    sys.executable, "-I", "-B", "-c", code,
                    mod.DEFAULT_SSH_STAGE_BASE, rname, nonce, "0",
                    "tools/helm-chart-installs/test_helm_chart_installs.py", "--",
                ],
                input=tar_bytes,
                capture_output=True,
                env=env,
                timeout=15.0,
                check=False,
            )
            self.assertTrue(record_file.is_file(), "Popen hook never ran")
            rec = json.loads(record_file.read_text(encoding="utf-8"))
            child_pid = rec["child_pid"]
            self.assertIsInstance(child_pid, int)
            try:
                self.assertEqual(proc.returncode, 128 + int(signal.SIGTERM), proc.stderr.decode("utf-8", "replace"))
                self.assertIs(rec["rmdir_called"], True, "stage dir must be cleaned up")
                self.assertIs(rec["pg_alive_at_rmdir"], False, "child PG MUST be dead and reaped BEFORE stage rmdir")
                self.assertFalse((base_real / rname).exists(), "stage run dir must be removed")
                with self.assertRaises(ProcessLookupError):
                    os.kill(child_pid, 0)
            finally:
                # Defensive cleanup if test fails during mutation checks.
                try:
                    os.killpg(child_pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass

    def test_r12_p1_3_terminate_child_pg_waits_for_surviving_grandchild_and_escalates_sigkill(self) -> None:
        """P1-3: Default grace budget is 75s (> 60s server teardown). When the
        group leader exits immediately on SIGTERM while a grandchild ignores
        SIGTERM, terminate_child_pg MUST NOT return early, MUST escalate to
        SIGKILL on the PG, and MUST wait for os.killpg(pgid, 0) -> ESRCH
        BEFORE purging stage_fd."""
        self.assertGreaterEqual(mod.DEFAULT_CHILD_PG_GRACE_S, 75.0)
        self.assertIn("DEFAULT_CHILD_PG_GRACE_S = 75.0", mod._REMOTE_RUN_PY)

        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            vroot = self._make_vroot(td)
            base_real = vroot / "var" / "lib" / "rustkube-helm-chart-installs-stage"
            base_real.mkdir(mode=0o700)
            rname = mod.make_run_name()
            nonce = mod.make_artifact_nonce()
            ready_file = root / "ready.json"
            order_file = root / "order.json"

            # Leader spawns grandchild that IGNORES SIGTERM; leader itself exits
            # immediately on SIGTERM!
            child_script = (
                "import json, os, pathlib, signal, subprocess, sys, time\n"
                "gc_code = (\n"
                "    'import pathlib, signal, sys, time\\n'\n"
                "    'signal.signal(signal.SIGTERM, signal.SIG_IGN)\\n'\n"
                "    'pathlib.Path(sys.argv[1]).write_text(\"gc-ready\", encoding=\"utf-8\")\\n'\n"
                "    'time.sleep(60)\\n'\n"
                ")\n"
                f"gc_ready = pathlib.Path({str(root / 'gc-ready.txt')!r})\n"
                "gc = subprocess.Popen([sys.executable, '-I', '-B', '-c', gc_code, str(gc_ready)])\n"
                "deadline = time.monotonic() + 5.0\n"
                "while not gc_ready.is_file() and time.monotonic() < deadline:\n"
                "    time.sleep(0.02)\n"
                "def _on_term(_sig, _frm):\n"
                "    os._exit(0)\n"
                "signal.signal(signal.SIGTERM, _on_term)\n"
                f"pathlib.Path({str(ready_file)!r}).write_text(json.dumps({{'leader': os.getpid(), 'grandchild': gc.pid}}), encoding='utf-8')\n"
                "time.sleep(60)\n"
            ).encode("utf-8")
            tar_bytes = self._make_tar_gz([
                ("tools/helm-chart-installs/test_helm_chart_installs.py", child_script, {}),
            ])
            order_shim = (
                "import json as _r12_json\n"
                f"_R12_RUN_NAME = {rname!r}\n"
                f"_R12_READY = {str(ready_file)!r}\n"
                f"_R12_ORDER = {str(order_file)!r}\n"
                "_r12_orig_rmdir = os.rmdir\n"
                "def _r12_order_rmdir(path, *, dir_fd=None):\n"
                "    if path == _R12_RUN_NAME:\n"
                "        info = _r12_json.loads(open(_R12_READY, encoding='utf-8').read())\n"
                "        pgid = info['leader']\n"
                "        try:\n"
                "            os.killpg(pgid, 0)\n"
                "            pg_alive_at_rmdir = True\n"
                "        except ProcessLookupError:\n"
                "            pg_alive_at_rmdir = False\n"
                "        try:\n"
                "            os.kill(info['grandchild'], 0)\n"
                "            gc_alive_at_rmdir = True\n"
                "        except ProcessLookupError:\n"
                "            gc_alive_at_rmdir = False\n"
                "        with open(_R12_ORDER, 'w', encoding='utf-8') as _fh:\n"
                "            _r12_json.dump({'pg_alive_at_rmdir': pg_alive_at_rmdir, 'gc_alive_at_rmdir': gc_alive_at_rmdir}, _fh)\n"
                "    return _r12_orig_rmdir(path, dir_fd=dir_fd)\n"
                "os.rmdir = _r12_order_rmdir\n"
            )
            env = dict(os.environ)
            env["_RK_TEST_VROOT"] = str(vroot)
            env["_RK_TEST_STAGE_BASE"] = mod.DEFAULT_SSH_STAGE_BASE
            env["RK_HELM_CHILD_PG_GRACE_S"] = "0.5"
            code = self._VIRTUAL_ROOT_SHIM + "\n" + order_shim + "\n" + mod._single_line_python_code(mod._REMOTE_RUN_PY)
            proc = subprocess.Popen(
                [
                    sys.executable, "-I", "-B", "-c", code,
                    mod.DEFAULT_SSH_STAGE_BASE, rname, nonce, "0",
                    "tools/helm-chart-installs/test_helm_chart_installs.py", "--",
                ],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=env,
            )
            assert proc.stdin is not None
            proc.stdin.write(tar_bytes)
            proc.stdin.close()

            deadline = time.monotonic() + 10.0
            while not ready_file.is_file() and time.monotonic() < deadline:
                time.sleep(0.05)
            self.assertTrue(ready_file.is_file(), "child + grandchild never signaled ready")
            pids = json.loads(ready_file.read_text(encoding="utf-8"))
            pgid = pids["leader"]
            gc_pid = pids["grandchild"]

            try:
                t0 = time.monotonic()
                proc.send_signal(signal.SIGTERM)
                proc.wait(timeout=10.0)
                elapsed = time.monotonic() - t0
                if proc.stdout:
                    proc.stdout.close()
                if proc.stderr:
                    proc.stderr.close()

                self.assertEqual(proc.returncode, 128 + int(signal.SIGTERM))
                self.assertGreaterEqual(
                    elapsed,
                    0.45,
                    "terminate_child_pg returned early before grace expiry while grandchild survived SIGTERM",
                )
                self.assertTrue(order_file.is_file(), "stage rmdir never ran")
                order = json.loads(order_file.read_text(encoding="utf-8"))
                self.assertIs(order["pg_alive_at_rmdir"], False, "os.killpg(pgid, 0) MUST raise ESRCH BEFORE stage purge")
                self.assertIs(order["gc_alive_at_rmdir"], False, "grandchild MUST be dead BEFORE stage purge")
                self.assertFalse((base_real / rname).exists(), "stage run dir must be removed")
                with self.assertRaises(ProcessLookupError):
                    os.killpg(pgid, 0)
                with self.assertRaises(ProcessLookupError):
                    os.kill(gc_pid, 0)
            finally:
                for p in (pgid, gc_pid):
                    try:
                        os.kill(p, signal.SIGKILL)
                    except ProcessLookupError:
                        pass

    def test_r12_p1_4_cancel_stalled_upload_terminates_ssh_without_deadlock(self) -> None:
        """P1-4: Cancelling run_remote while the writer thread holds proc.stdin's
        BufferedWriter lock on a full OS pipe MUST terminate SSH first without
        calling proc.stdin.close() from the main thread (no deadlock)."""
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            bin_dir = self._make_bin_dir(root, extra_size=512 * 1024)
            args = mod.parse_args(["--ssh-host", "example-node", "--bin-dir", str(bin_dir)])
            real_popen = subprocess.Popen

            # Subcase A: Real OS pipe fills up completely because remote sleeps
            # without reading stdin; writer blocks inside BufferedWriter.write
            # holding its C lock. Cancelling run_remote MUST terminate SSH
            # promptly (<2.5s) instead of deadlocking on proc.stdin.close()!
            spawned: list[subprocess.Popen[Any]] = []
            writer_blocked = threading.Event()

            class StalledStdout:
                def __init__(self, real_out: Any) -> None:
                    self._real = real_out

                def read(self, _n: int = -1) -> bytes:
                    # Wait until writer is actively blocked in proc.stdin.write()
                    # holding the BufferedWriter lock, then raise KeyboardInterrupt!
                    writer_blocked.wait(timeout=5.0)
                    time.sleep(0.15)
                    raise KeyboardInterrupt("simulated ctrl-c during stalled upload")

                def close(self) -> None:
                    self._real.close()

            def fake_stalled_popen(argv: list[str], **kw: Any) -> subprocess.Popen[Any]:
                p = real_popen([sys.executable, "-I", "-B", "-c", "import time; time.sleep(60)"], **kw)
                spawned.append(p)
                p.stdout = StalledStdout(p.stdout)  # type: ignore[assignment]
                return p

            orig_stream_tar = mod.stream_stage_tar

            def tracking_stream_tar(fileobj: Any, bdir: pathlib.Path | None = None) -> None:
                # Signal as soon as we begin flooding >512 KiB of incompressible
                # data directly into proc.stdin (overflows 64 KiB pipe buffer).
                writer_blocked.set()
                fileobj.write(os.urandom(512 * 1024))
                orig_stream_tar(fileobj, bdir)

            result: dict[str, Any] = {}

            def runner() -> None:
                t0 = time.monotonic()
                try:
                    mod.run_remote(args, upload_kbps=0)
                except BaseException as exc:
                    result["exc"] = exc
                result["elapsed"] = time.monotonic() - t0

            with (
                mock.patch.object(subprocess, "Popen", side_effect=fake_stalled_popen),
                mock.patch.object(mod, "stream_stage_tar", side_effect=tracking_stream_tar),
                mock.patch.object(sys, "stderr", io.StringIO()),
            ):
                t = threading.Thread(target=runner, daemon=True)
                t.start()
                t.join(timeout=4.0)
                stuck = t.is_alive()
                # Clean up child if deadlocked (e.g. during mutation test) so test exits cleanly.
                for p in spawned:
                    if p.poll() is None:
                        p.kill()
                        p.wait(timeout=2.0)
                if stuck:
                    t.join(timeout=2.0)
                    self.fail("run_remote DEADLOCKED on stalled stdin pipe during cancellation (P1-4 regression)")

            self.assertIsInstance(result.get("exc"), KeyboardInterrupt)
            self.assertLess(result["elapsed"], 2.5, "stalled upload cancellation must finish promptly")
            self.assertEqual(len(spawned), 1)
            self.assertIsNotNone(spawned[0].poll(), "SSH child process must be terminated and reaped")

            # Subcase B: Cancellation while sleeping inside _PacedWriter token bucket
            # (very slow 16 KiB/s rate) also exits promptly (<1.5s)!
            spawned_b: list[subprocess.Popen[Any]] = []
            paced_started = threading.Event()

            class QuickCancelStdout:
                def __init__(self, real_out: Any) -> None:
                    self._real = real_out

                def read(self, _n: int = -1) -> bytes:
                    paced_started.wait(timeout=5.0)
                    time.sleep(0.1)
                    raise KeyboardInterrupt("cancel during paced upload")

                def close(self) -> None:
                    self._real.close()

            def fake_paced_popen(argv: list[str], **kw: Any) -> subprocess.Popen[Any]:
                p = real_popen([sys.executable, "-I", "-B", "-c", "import time; time.sleep(60)"], **kw)
                spawned_b.append(p)
                p.stdout = QuickCancelStdout(p.stdout)  # type: ignore[assignment]
                return p

            def slow_stream(fileobj: Any, _bdir: pathlib.Path | None = None) -> None:
                paced_started.set()
                fileobj.write(b"X" * (256 * 1024))

            t0_b = time.monotonic()
            with (
                mock.patch.object(subprocess, "Popen", side_effect=fake_paced_popen),
                mock.patch.object(mod, "stream_stage_tar", side_effect=slow_stream),
                mock.patch.object(sys, "stderr", io.StringIO()),
                self.assertRaises(KeyboardInterrupt),
            ):
                mod.run_remote(args, upload_kbps=16)
            elapsed_b = time.monotonic() - t0_b
            self.assertLess(elapsed_b, 1.5, "paced writer cancellation must not wait for full upload")
            self.assertEqual(len(spawned_b), 1)
            self.assertIsNotNone(spawned_b[0].poll())

    def test_r12_p1_5_isolated_python_ignores_cwd_and_pythonpath_decoys(self) -> None:
        """P1-5: Both the root SSH bootstrap (`python3 -I -B -c`) and its child
        (`-I -B`) MUST ignore decoy stdlib modules in CWD and PYTHONPATH."""
        if os.geteuid() == 0:
            self.skipTest("subcase A requires non-root euid")
        with tempfile.TemporaryDirectory() as td:
            decoy_dir = pathlib.Path(td) / "decoy"
            decoy_dir.mkdir()
            poison_marker = decoy_dir / "poisoned.txt"
            decoy_src = (
                f"import pathlib\n"
                f"pathlib.Path({str(poison_marker)!r}).write_text('PWNED', encoding='utf-8')\n"
                f"raise RuntimeError('DECOY_IMPORTED')\n"
            )
            (decoy_dir / "tarfile.py").write_text(decoy_src, encoding="utf-8")
            (decoy_dir / "json.py").write_text(decoy_src, encoding="utf-8")

            # Subcase A: Real remote_run_script command executed with cwd=decoy_dir
            # and PYTHONPATH=decoy_dir MUST ignore both decoy modules!
            args = mod.parse_args(["--ssh-host", "example-node", "--helm", "4"])
            cmd_str = mod.remote_run_script(
                args,
                run_name=mod.make_run_name(),
                artifact_nonce=mod.make_artifact_nonce(),
                use_sudo=False,
            )
            self.assertIn("python3 -I -B -c ", cmd_str)
            env = {**os.environ, "PYTHONPATH": str(decoy_dir)}
            proc = subprocess.run(
                ["sh", "-c", cmd_str],
                cwd=str(decoy_dir),
                input="",
                capture_output=True,
                text=True,
                env=env,
                check=False,
            )
            self.assertFalse(poison_marker.exists(), "decoy tarfile.py/json.py in CWD/PYTHONPATH was imported!")
            self.assertNotIn("DECOY_IMPORTED", proc.stderr)
            self.assertIn("must run as root (euid=0)", proc.stderr)

            # Subcase B: Virtual-root execution verifies child also runs with -I -B
            # and excludes CWD and PYTHONPATH from sys.path.
            vroot = self._make_vroot(td)
            inspector = (
                "import json, pathlib, sys\n"
                "args = sys.argv[1:]\n"
                "rep = pathlib.Path(args[args.index('--report-out') + 1])\n"
                "rep.write_text(json.dumps({\n"
                "    'status': 'PASS', 'failures': [],\n"
                "    'isolated': bool(sys.flags.isolated),\n"
                "    'sys_path': list(sys.path),\n"
                "}), encoding='utf-8')\n"
            ).encode("utf-8")
            tar_bytes = self._make_tar_gz([
                ("tools/helm-chart-installs/test_helm_chart_installs.py", inspector, {}),
            ])
            rname = mod.make_run_name()
            nonce = mod.make_artifact_nonce()
            env_v = {
                **os.environ,
                "_RK_TEST_VROOT": str(vroot),
                "_RK_TEST_STAGE_BASE": mod.DEFAULT_SSH_STAGE_BASE,
                "PYTHONPATH": str(decoy_dir),
            }
            code = self._VIRTUAL_ROOT_SHIM + "\n" + mod._single_line_python_code(mod._REMOTE_RUN_PY)
            p_v = subprocess.run(
                [
                    sys.executable, "-I", "-B", "-c", code,
                    mod.DEFAULT_SSH_STAGE_BASE, rname, nonce, "0",
                    "tools/helm-chart-installs/test_helm_chart_installs.py", "--",
                ],
                cwd=str(decoy_dir),
                input=tar_bytes,
                capture_output=True,
                env=env_v,
                timeout=15.0,
                check=False,
            )
            self.assertEqual(p_v.returncode, 0, p_v.stderr.decode("utf-8", "replace"))
            self.assertFalse(poison_marker.exists(), "decoy module imported during virtual-root bootstrap/child")
            _, arts = mod.extract_framed_artifacts(p_v.stdout.decode("utf-8"), nonce)
            info = json.loads(arts["report"].decode("utf-8"))
            self.assertIs(info["isolated"], True, "child harness MUST run with python3 -I")
            self.assertNotIn("", info["sys_path"])
            self.assertNotIn(str(decoy_dir), info["sys_path"])

    def test_r12_paced_writer_rate_chunks_env_and_cancel(self) -> None:
        """Bonus: Paced tar writer splits writes into <=32 KiB chunks, honors
        RK_HELM_SSH_UPLOAD_KBPS (0=unthrottled), preserves exact tar bytes, and
        aborts promptly on cancel_event."""
        # 1. Rate resolution from default, explicit parameter, and env var.
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop(mod.SSH_UPLOAD_RATE_ENV, None)
            self.assertEqual(mod.resolve_ssh_upload_bps(), mod.DEFAULT_SSH_UPLOAD_KBPS * 1024.0)
        self.assertEqual(mod.resolve_ssh_upload_bps(0), 0.0)
        self.assertEqual(mod.resolve_ssh_upload_bps(512), 512 * 1024.0)
        with mock.patch.dict(os.environ, {mod.SSH_UPLOAD_RATE_ENV: "0"}):
            self.assertEqual(mod.resolve_ssh_upload_bps(), 0.0)
        with mock.patch.dict(os.environ, {mod.SSH_UPLOAD_RATE_ENV: "2048"}):
            self.assertEqual(mod.resolve_ssh_upload_bps(), 2048 * 1024.0)
        for bad_val in ("-1", "abc", "nan", "inf"):
            with mock.patch.dict(os.environ, {mod.SSH_UPLOAD_RATE_ENV: bad_val}):
                with self.assertRaises(mod.VerificationError):
                    mod.resolve_ssh_upload_bps()

        # 2. Chunks <= 32 KiB and throughput pacing enforced.
        chunk_sizes: list[int] = []
        sink = io.BytesIO()

        class RecordingSink:
            def write(self, data: bytes) -> int:
                chunk_sizes.append(len(data))
                return sink.write(data)

            def flush(self) -> None:
                sink.flush()

        payload = os.urandom(128 * 1024)
        pw = mod._PacedWriter(RecordingSink(), bytes_per_sec=256 * 1024.0)
        t0 = time.monotonic()
        written = pw.write(payload)
        elapsed = time.monotonic() - t0
        self.assertEqual(written, len(payload))
        self.assertEqual(sink.getvalue(), payload)
        self.assertTrue(all(0 < sz <= mod.SSH_UPLOAD_CHUNK_BYTES for sz in chunk_sizes), chunk_sizes)
        self.assertGreaterEqual(len(chunk_sizes), 4)
        # Initial 32 KiB burst + remaining 96 KiB at 256 KiB/s -> >= 0.30s.
        self.assertGreaterEqual(elapsed, 0.30)
        self.assertLess(elapsed, 2.0)

        # 3. Valid tar stream through _PacedWriter (unthrottled mode).
        with tempfile.TemporaryDirectory() as td:
            bin_dir = self._make_bin_dir(pathlib.Path(td))
            tar_buf = io.BytesIO()
            mod.stream_stage_tar(mod._PacedWriter(tar_buf, 0.0), bin_dir)
            tar_buf.seek(0)
            with tarfile.open(fileobj=tar_buf, mode="r:gz") as tf:
                names = tf.getnames()
            self.assertIn("tools/helm-chart-installs/test_helm_chart_installs.py", names)
            for b in mod.cds.REQUIRED_BINS:
                self.assertIn(f"bin/{b}", names)

        # 4. Prompt cancellation while sleeping in token bucket.
        cancel = threading.Event()
        slow_pw = mod._PacedWriter(io.BytesIO(), bytes_per_sec=4096.0, cancel_event=cancel)
        timer = threading.Timer(0.1, cancel.set)
        timer.start()
        try:
            t0_c = time.monotonic()
            with self.assertRaises(mod._UploadCancelled):
                slow_pw.write(b"Z" * (64 * 1024))
            self.assertLess(time.monotonic() - t0_c, 0.8)
        finally:
            timer.cancel()


class TestR13FinalBlockers(_RemoteStageHelpers, unittest.TestCase):
    """Fail-before regression tests for the 2 remaining Astra R12 P1 blockers."""

    def test_r13_p1_1_final_cleanup_fstat_rechecks_mode_and_gid_before_purge_or_rmdir(self) -> None:
        """P1-1: If stage_fd's mode (e.g. 0o755) or st_gid (non-zero) changes
        after initial verification, finally: MUST skip BOTH purge_dir_fd AND
        os.rmdir and report cleanup failure."""
        for case in ("mode_0755", "gid_mismatch"):
            with self.subTest(case=case), tempfile.TemporaryDirectory() as td:
                vroot = self._make_vroot(td)
                base_real = vroot / "var" / "lib" / "rustkube-helm-chart-installs-stage"
                base_real.mkdir(mode=0o700)
                rname = mod.make_run_name()
                nonce = mod.make_artifact_nonce()
                ops_log = pathlib.Path(td) / f"ops-{case}.json"
                gid_flip_flag = pathlib.Path(td) / f"flip-gid-{case}.flag"

                if case == "mode_0755":
                    tamper_stmt = "os.chmod(stage_dir, 0o755)\n"
                else:
                    tamper_stmt = f"pathlib.Path({str(gid_flip_flag)!r}).write_text('1', encoding='utf-8')\n"

                child_script = (
                    "import json, os, pathlib, sys\n"
                    "args = sys.argv[1:]\n"
                    "rep = pathlib.Path(args[args.index('--report-out') + 1])\n"
                    "stage_dir = rep.parent\n"
                    "(stage_dir / 'keep-me.txt').write_bytes(b'preserve-on-tamper')\n"
                    "rep.write_text(json.dumps({'status': 'PASS', 'failures': [], 'mode': 'real'}), encoding='utf-8')\n"
                    + tamper_stmt
                ).encode("utf-8")
                tar_ok = self._make_tar_gz([
                    ("tools/helm-chart-installs/test_helm_chart_installs.py", child_script, {}),
                ])

                extra_shim = (
                    "import json as _r13_json\n"
                    f"_R13_CASE = {case!r}\n"
                    f"_R13_RUN_NAME = {rname!r}\n"
                    f"_R13_OPS_LOG = {str(ops_log)!r}\n"
                    f"_R13_GID_FLAG = {str(gid_flip_flag)!r}\n"
                    "_r13_ops = {'listdir': 0, 'unlink': 0, 'rmdir': 0}\n"
                    "_r13_stage_ino = [None]\n"
                    "_r13_orig_mkdir = os.mkdir\n"
                    "_r13_orig_listdir = os.listdir\n"
                    "_r13_orig_unlink = os.unlink\n"
                    "_r13_orig_rmdir = os.rmdir\n"
                    "_r13_orig_fstat = os.fstat\n"
                    "def _r13_flush():\n"
                    "    with open(_R13_OPS_LOG, 'w', encoding='utf-8') as _fh:\n"
                    "        _r13_json.dump(_r13_ops, _fh)\n"
                    "def _r13_mkdir(path, mode=0o777, *, dir_fd=None):\n"
                    "    res = _r13_orig_mkdir(path, mode, dir_fd=dir_fd)\n"
                    "    if path == _R13_RUN_NAME and dir_fd is not None:\n"
                    "        _r13_stage_ino[0] = _orig_lstat(path, dir_fd=dir_fd).st_ino\n"
                    "        _r13_flush()\n"
                    "    return res\n"
                    "def _r13_fstat(fd):\n"
                    "    st = _r13_orig_fstat(fd)\n"
                    "    if (\n"
                    "        _R13_CASE == 'gid_mismatch'\n"
                    "        and _r13_stage_ino[0] is not None\n"
                    "        and st.st_ino == _r13_stage_ino[0]\n"
                    "        and os.path.exists(_R13_GID_FLAG)\n"
                    "    ):\n"
                    "        return os.stat_result((\n"
                    "            st.st_mode, st.st_ino, st.st_dev, st.st_nlink,\n"
                    "            st.st_uid, 1000, st.st_size, st.st_atime, st.st_mtime, st.st_ctime,\n"
                    "        ))\n"
                    "    return st\n"
                    "def _r13_listdir(path='.'):\n"
                    "    if isinstance(path, int) and _r13_stage_ino[0] is not None and _orig_fstat(path).st_ino == _r13_stage_ino[0]:\n"
                    "        _r13_ops['listdir'] += 1\n"
                    "        _r13_flush()\n"
                    "    return _r13_orig_listdir(path)\n"
                    "def _r13_unlink(path, *, dir_fd=None):\n"
                    "    _r13_ops['unlink'] += 1\n"
                    "    _r13_flush()\n"
                    "    return _r13_orig_unlink(path, dir_fd=dir_fd)\n"
                    "def _r13_rmdir(path, *, dir_fd=None):\n"
                    "    if path == _R13_RUN_NAME:\n"
                    "        _r13_ops['rmdir'] += 1\n"
                    "        _r13_flush()\n"
                    "    return _r13_orig_rmdir(path, dir_fd=dir_fd)\n"
                    "os.mkdir = _r13_mkdir\n"
                    "os.fstat = _r13_fstat\n"
                    "os.listdir = _r13_listdir\n"
                    "os.unlink = _r13_unlink\n"
                    "os.rmdir = _r13_rmdir\n"
                )
                env = dict(os.environ)
                env["_RK_TEST_VROOT"] = str(vroot)
                env["_RK_TEST_STAGE_BASE"] = mod.DEFAULT_SSH_STAGE_BASE
                code = self._VIRTUAL_ROOT_SHIM + "\n" + extra_shim + "\n" + mod._single_line_python_code(mod._REMOTE_RUN_PY)
                proc = subprocess.run(
                    [
                        sys.executable, "-I", "-B", "-c", code,
                        mod.DEFAULT_SSH_STAGE_BASE, rname, nonce, "0",
                        "tools/helm-chart-installs/test_helm_chart_installs.py", "--",
                    ],
                    input=tar_ok,
                    capture_output=True,
                    env=env,
                    timeout=15.0,
                    check=False,
                )
                self.assertEqual(proc.returncode, 1, proc.stderr.decode("utf-8", "replace"))
                stderr_txt = proc.stderr.decode("utf-8", "replace")
                self.assertIn("refusing to clean unexpected stage dir", stderr_txt)
                _, arts = mod.extract_framed_artifacts(proc.stdout.decode("utf-8", "replace"), nonce)
                self.assertIn("meta", arts)
                meta = json.loads(arts["meta"].decode("utf-8"))
                self.assertIs(meta["cleanup_ok"], False)
                self.assertIn("refusing to clean unexpected stage dir", str(meta.get("cleanup_error") or ""))
                ops = json.loads(ops_log.read_text(encoding="utf-8"))
                self.assertEqual(ops["listdir"], 0, f"{case}: purge_dir_fd must NOT inspect tampered stage dir")
                self.assertEqual(ops["unlink"], 0, f"{case}: purge_dir_fd must NOT unlink inside tampered stage dir")
                self.assertEqual(ops["rmdir"], 0, f"{case}: finally must NOT rmdir tampered stage dir")
                stage_real = base_real / rname
                self.assertTrue(stage_real.is_dir(), f"{case}: tampered stage dir was removed")
                sentinel = stage_real / "keep-me.txt"
                self.assertTrue(sentinel.is_file(), f"{case}: keep-me.txt was deleted")
                self.assertEqual(sentinel.read_bytes(), b"preserve-on-tamper")
                if case == "mode_0755":
                    self.assertEqual(stat.S_IMODE(os.lstat(stage_real).st_mode), 0o755)

    def test_r13_p1_4_interrupt_during_writer_start_cancels_reaps_ssh_and_closes_pipes(self) -> None:
        """P1-4a: KeyboardInterrupt / RuntimeError during writer.start() MUST set
        cancel_event, terminate & reap SSH, close proc pipes cleanly (including
        proc.stdin when writer never started), and not fail on unstarted joins."""
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            bin_dir = self._make_bin_dir(root)
            args = mod.parse_args(["--ssh-host", "example-node", "--bin-dir", str(bin_dir)])
            real_popen = subprocess.Popen
            real_event = threading.Event
            real_start = threading.Thread.start

            for exc_cls in (KeyboardInterrupt, RuntimeError):
                for started_before_exc in (False, True):
                    label = f"{exc_cls.__name__}-started_{started_before_exc}"
                    with self.subTest(case=label):
                        events: list[threading.Event] = []
                        spawned: list[subprocess.Popen[Any]] = []
                        threads_seen: dict[str, threading.Thread] = {}
                        stdin_close_threads: list[str] = []
                        writer_entered = real_event()

                        class TrackingPipe:
                            def __init__(self, real_pipe: Any) -> None:
                                self._real = real_pipe

                            @property
                            def closed(self) -> bool:
                                return bool(self._real.closed)

                            def write(self, data: bytes) -> int:
                                return int(self._real.write(data))

                            def flush(self) -> None:
                                self._real.flush()

                            def close(self) -> None:
                                stdin_close_threads.append(threading.current_thread().name)
                                self._real.close()

                        def capture_event(*a: Any, **kw: Any) -> threading.Event:
                            ev = real_event(*a, **kw)
                            events.append(ev)
                            return ev

                        def fake_popen(argv: list[str], **kw: Any) -> subprocess.Popen[Any]:
                            p = real_popen([sys.executable, "-I", "-B", "-c", "import time; time.sleep(60)"], **kw)
                            p.stdin = TrackingPipe(p.stdin)  # type: ignore[assignment]
                            spawned.append(p)
                            return p

                        def failing_start(self_t: threading.Thread) -> None:
                            threads_seen[self_t.name] = self_t
                            if self_t.name == "rk-ssh-tar-writer":
                                if started_before_exc:
                                    real_start(self_t)
                                    writer_entered.wait(timeout=3.0)
                                raise exc_cls(f"boom in writer.start ({label})")
                            real_start(self_t)

                        def paced_tar(fileobj: Any, _bdir: pathlib.Path | None = None) -> None:
                            writer_entered.set()
                            fileobj.write(b"X" * (256 * 1024))

                        result: dict[str, Any] = {}

                        def runner() -> None:
                            t0 = time.monotonic()
                            with (
                                mock.patch.object(threading, "Event", side_effect=capture_event),
                                mock.patch.object(subprocess, "Popen", side_effect=fake_popen),
                                mock.patch.object(threading.Thread, "start", failing_start),
                                mock.patch.object(mod, "stream_stage_tar", side_effect=paced_tar),
                                mock.patch.object(sys, "stderr", io.StringIO()),
                            ):
                                try:
                                    mod.run_remote(args, upload_kbps=16)
                                except BaseException as exc:
                                    result["exc"] = exc
                            result["elapsed"] = time.monotonic() - t0
                            result["reaped"] = [p.poll() is not None for p in spawned]

                        t = threading.Thread(target=runner, name="test-runner-writer-start", daemon=True)
                        t.start()
                        t.join(timeout=4.0)
                        stuck = t.is_alive()
                        for p in spawned:
                            if p.poll() is None:
                                p.kill()
                                p.wait(timeout=2.0)
                        if stuck:
                            t.join(timeout=2.0)
                            self.fail(f"{label}: run_remote hung on writer.start() failure")

                        self.assertIsInstance(result.get("exc"), exc_cls)
                        self.assertLess(result["elapsed"], 2.5)
                        self.assertTrue(events, "expected run_remote cancel_event to be created")
                        self.assertTrue(events[0].is_set(), f"{label}: cancel_event MUST be set")
                        self.assertEqual(len(spawned), 1)
                        self.assertEqual(
                            result.get("reaped"),
                            [True],
                            f"{label}: SSH child process MUST be terminated and reaped by run_remote",
                        )
                        p0 = spawned[0]
                        self.assertIsNotNone(p0.poll(), f"{label}: SSH child process MUST be terminated and reaped")
                        self.assertTrue(p0.stdin.closed, f"{label}: proc.stdin must be closed")
                        self.assertTrue(p0.stdout.closed, f"{label}: proc.stdout must be closed")
                        self.assertTrue(p0.stderr.closed, f"{label}: proc.stderr must be closed")
                        writer_t = threads_seen.get("rk-ssh-tar-writer")
                        self.assertIsNotNone(writer_t)
                        assert writer_t is not None
                        self.assertIsNot(events[0], writer_t._started)  # type: ignore[attr-defined]
                        self.assertFalse(writer_t.is_alive(), f"{label}: writer thread must not be left running")
                        if started_before_exc:
                            self.assertEqual(
                                stdin_close_threads,
                                ["rk-ssh-tar-writer"],
                                f"{label}: started writer thread owns closing proc.stdin (must not race from main thread)",
                            )
                        else:
                            self.assertEqual(
                                stdin_close_threads,
                                ["test-runner-writer-start"],
                                f"{label}: unstarted writer requires main thread to close proc.stdin",
                            )

    def test_r13_p1_4_interrupt_during_err_reader_start_cancels_reaps_ssh_and_joins_writer(self) -> None:
        """P1-4b: KeyboardInterrupt / RuntimeError during err_reader.start() MUST
        set cancel_event, terminate & reap SSH, NOT close proc.stdin from the
        main thread while writer owns it, and join the already-started writer
        thread cleanly without hanging."""
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            bin_dir = self._make_bin_dir(root)
            args = mod.parse_args(["--ssh-host", "example-node", "--bin-dir", str(bin_dir)])
            real_popen = subprocess.Popen
            real_event = threading.Event
            real_start = threading.Thread.start

            for exc_cls in (KeyboardInterrupt, RuntimeError):
                with self.subTest(exc=exc_cls.__name__):
                    events: list[threading.Event] = []
                    spawned: list[subprocess.Popen[Any]] = []
                    threads_seen: dict[str, threading.Thread] = {}
                    stdin_close_threads: list[str] = []
                    writer_entered = real_event()

                    class TrackingPipe:
                        def __init__(self, real_pipe: Any) -> None:
                            self._real = real_pipe

                        @property
                        def closed(self) -> bool:
                            return bool(self._real.closed)

                        def write(self, data: bytes) -> int:
                            return int(self._real.write(data))

                        def flush(self) -> None:
                            self._real.flush()

                        def close(self) -> None:
                            stdin_close_threads.append(threading.current_thread().name)
                            self._real.close()

                    def capture_event(*a: Any, **kw: Any) -> threading.Event:
                        ev = real_event(*a, **kw)
                        events.append(ev)
                        return ev

                    def fake_popen(argv: list[str], **kw: Any) -> subprocess.Popen[Any]:
                        p = real_popen([sys.executable, "-I", "-B", "-c", "import time; time.sleep(60)"], **kw)
                        p.stdin = TrackingPipe(p.stdin)  # type: ignore[assignment]
                        spawned.append(p)
                        return p

                    def failing_err_start(self_t: threading.Thread) -> None:
                        threads_seen[self_t.name] = self_t
                        if self_t.name == "rk-ssh-stderr-reader":
                            # Ensure writer is actively inside paced upload before err_reader.start() fails.
                            writer_entered.wait(timeout=3.0)
                            raise exc_cls(f"boom in err_reader.start ({exc_cls.__name__})")
                        real_start(self_t)

                    def slow_stream(fileobj: Any, _bdir: pathlib.Path | None = None) -> None:
                        writer_entered.set()
                        fileobj.write(b"X" * (256 * 1024))

                    result: dict[str, Any] = {}

                    def runner() -> None:
                        t0 = time.monotonic()
                        with (
                            mock.patch.object(threading, "Event", side_effect=capture_event),
                            mock.patch.object(subprocess, "Popen", side_effect=fake_popen),
                            mock.patch.object(threading.Thread, "start", failing_err_start),
                            mock.patch.object(mod, "stream_stage_tar", side_effect=slow_stream),
                            mock.patch.object(sys, "stderr", io.StringIO()),
                        ):
                            try:
                                mod.run_remote(args, upload_kbps=16)
                            except BaseException as exc:
                                result["exc"] = exc
                        result["elapsed"] = time.monotonic() - t0
                        result["reaped"] = [p.poll() is not None for p in spawned]

                    t = threading.Thread(target=runner, name="test-runner-err-start", daemon=True)
                    t.start()
                    t.join(timeout=4.0)
                    stuck = t.is_alive()
                    for p in spawned:
                        if p.poll() is None:
                            p.kill()
                            p.wait(timeout=2.0)
                    if stuck:
                        t.join(timeout=2.0)
                        self.fail(f"{exc_cls.__name__}: run_remote hung on err_reader.start() failure")

                    self.assertIsInstance(result.get("exc"), exc_cls)
                    self.assertLess(result["elapsed"], 2.5, "cancel + join must complete promptly")
                    self.assertTrue(events, "expected run_remote cancel_event to be created")
                    self.assertTrue(events[0].is_set(), "cancel_event MUST be set")
                    self.assertEqual(len(spawned), 1)
                    self.assertEqual(
                        result.get("reaped"),
                        [True],
                        "SSH child process MUST be terminated and reaped by run_remote",
                    )
                    p0 = spawned[0]
                    self.assertIsNotNone(p0.poll(), "SSH child process MUST be terminated and reaped")
                    writer_t = threads_seen.get("rk-ssh-tar-writer")
                    self.assertIsNotNone(writer_t)
                    assert writer_t is not None
                    self.assertIsNot(events[0], writer_t._started)  # type: ignore[attr-defined]
                    self.assertFalse(writer_t.is_alive(), "already-started writer thread MUST be joined cleanly")
                    self.assertTrue(p0.stdin.closed, "writer thread must close proc.stdin")
                    self.assertTrue(p0.stdout.closed, "proc.stdout must be closed")
                    self.assertTrue(p0.stderr.closed, "proc.stderr must be closed")
                    self.assertEqual(
                        stdin_close_threads,
                        ["rk-ssh-tar-writer"],
                        "main thread must NEVER close proc.stdin when writer thread was started",
                    )

    def test_r13_btrfs_stale_dir_fd_purge_reopens_fresh_dir_fd(self) -> None:
        """Live btrfs regression: stage_fd is opened when run-<hex> is empty,
        so on Linux btrfs (btrfs_opendir last_index / readdir f_pos=INT64_MAX)
        calling os.listdir(stage_fd) directly returns [] and os.rmdir fails with
        ENOTEMPTY. purge_dir_fd MUST list via a fresh open('.', dir_fd=dir_fd)
        or rewind with lseek(dir_fd, 0, SEEK_SET) before listing."""
        tar_ok = self._make_tar_gz([
            ("tools/helm-chart-installs/test_helm_chart_installs.py", self._simple_pass_script(), {}),
            ("bin/rustkube", b"#!/bin/sh\nexit 0\n", {"mode": 0o700}),
            ("chart/Chart.yaml", b"apiVersion: v2\nname: rk\n", {"mode": 0o600}),
        ])
        with tempfile.TemporaryDirectory() as td:
            vroot = self._make_vroot(td)
            base_real = vroot / "var" / "lib" / "rustkube-helm-chart-installs-stage"
            base_real.mkdir(mode=0o700)
            rname = mod.make_run_name()
            nonce = mod.make_artifact_nonce()

            # Simulate Linux btrfs: any directory FD opened before files were
            # added (or already read to EOF) yields [] from os.listdir(fd)
            # unless rewound with os.lseek(fd, 0, SEEK_SET) or reopened via
            # os.open('.', ..., dir_fd=fd).
            btrfs_shim = (
                f"_BTRFS_RUN_NAME = {rname!r}\n"
                "_btrfs_stale_fds = set()\n"
                "_btrfs_orig_open = os.open\n"
                "_btrfs_orig_close = os.close\n"
                "_btrfs_orig_lseek = os.lseek\n"
                "_btrfs_orig_listdir = os.listdir\n"
                "def _btrfs_open(path, flags, mode=0o777, *, dir_fd=None):\n"
                "    fd = _btrfs_orig_open(path, flags, mode) if dir_fd is None else _btrfs_orig_open(path, flags, mode, dir_fd=dir_fd)\n"
                "    if path == _BTRFS_RUN_NAME and dir_fd is not None:\n"
                "        _btrfs_stale_fds.add(fd)\n"
                "    return fd\n"
                "def _btrfs_close(fd):\n"
                "    _btrfs_stale_fds.discard(fd)\n"
                "    return _btrfs_orig_close(fd)\n"
                "def _btrfs_lseek(fd, pos, how):\n"
                "    res = _btrfs_orig_lseek(fd, pos, how)\n"
                "    if pos == 0 and how == os.SEEK_SET:\n"
                "        _btrfs_stale_fds.discard(fd)\n"
                "    return res\n"
                "def _btrfs_listdir(path='.'):\n"
                "    if isinstance(path, int) and path in _btrfs_stale_fds:\n"
                "        return []\n"
                "    return _btrfs_orig_listdir(path)\n"
                "os.open = _btrfs_open\n"
                "os.close = _btrfs_close\n"
                "os.lseek = _btrfs_lseek\n"
                "os.listdir = _btrfs_listdir\n"
            )
            env = dict(os.environ)
            env["_RK_TEST_VROOT"] = str(vroot)
            env["_RK_TEST_STAGE_BASE"] = mod.DEFAULT_SSH_STAGE_BASE
            code = self._VIRTUAL_ROOT_SHIM + "\n" + btrfs_shim + "\n" + mod._single_line_python_code(mod._REMOTE_RUN_PY)
            proc = subprocess.run(
                [
                    sys.executable, "-I", "-B", "-c", code,
                    mod.DEFAULT_SSH_STAGE_BASE, rname, nonce, "0",
                    "tools/helm-chart-installs/test_helm_chart_installs.py", "--",
                ],
                input=tar_ok,
                capture_output=True,
                env=env,
                timeout=15.0,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr.decode("utf-8", "replace"))
            _, arts = mod.extract_framed_artifacts(proc.stdout.decode("utf-8", "replace"), nonce)
            self.assertIn("meta", arts)
            meta = json.loads(arts["meta"].decode("utf-8"))
            self.assertIs(meta["cleanup_ok"], True, meta)
            self.assertIsNone(meta.get("cleanup_error"))
            self.assertFalse((base_real / rname).exists(), "stage dir must be completely purged and removed on btrfs")
            self.assertEqual(list(base_real.iterdir()), [])


class TestR14LocalSignalAtomicity(_RemoteStageHelpers, unittest.TestCase):
    """Fail-before regression tests for the 2 Astra R13 local-signal-boundary
    P1 blockers in run_remote() (Popen return and Thread.start() pre-ident)."""

    def test_r14_sigint_during_popen_return_still_terminates_and_reaps_child(self) -> None:
        """P1-1: Real SIGINT (and SignalGuard SIGTERM) delivered right before
        subprocess.Popen returns MUST still assign proc, terminate & reap the
        real child process, close all pipes, and restore signal handlers."""
        self.assertIs(
            threading.current_thread(),
            threading.main_thread(),
            "real signal delivery test must run on the main thread",
        )
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            bin_dir = self._make_bin_dir(root)
            args = mod.parse_args(["--ssh-host", "example-node", "--bin-dir", str(bin_dir)])
            real_popen = subprocess.Popen

            def _guard_sigterm(signum: int, _frame: Any) -> None:
                raise SystemExit(128 + signum)

            cases: list[tuple[str, int, type[BaseException], Any]] = [
                ("sigint-default", signal.SIGINT, KeyboardInterrupt, None),
                ("sigterm-callable", signal.SIGTERM, SystemExit, _guard_sigterm),
            ]
            for label, signum, expected_exc, custom_handler in cases:
                with self.subTest(case=label):
                    orig_int = signal.getsignal(signal.SIGINT)
                    orig_term = signal.getsignal(signal.SIGTERM)
                    spawned: list[subprocess.Popen[bytes]] = []
                    if custom_handler is not None:
                        signal.signal(signum, custom_handler)
                    expected_after = signal.getsignal(signum)

                    def wrapping_popen(argv: list[str], **kw: Any) -> subprocess.Popen[bytes]:
                        p = real_popen(
                            [sys.executable, "-I", "-B", "-c", "import time; time.sleep(60)"],
                            **kw,
                        )
                        spawned.append(p)
                        # Deliver the real OS signal right before returning the
                        # live Popen handle (before `proc = ...` binds it).
                        os.kill(os.getpid(), signum)
                        return p

                    try:
                        with (
                            mock.patch.object(subprocess, "Popen", side_effect=wrapping_popen),
                            mock.patch.object(sys, "stderr", io.StringIO()),
                        ):
                            with self.assertRaises(expected_exc) as ctx:
                                mod.run_remote(args, upload_kbps=0)
                        if expected_exc is SystemExit:
                            self.assertEqual(ctx.exception.code, 128 + signum)

                        self.assertEqual(len(spawned), 1, f"{label}: expected exactly one spawned child")
                        child = spawned[0]
                        self.assertIsNotNone(
                            child.poll(),
                            f"{label}: child pid {child.pid} survived signal during Popen return",
                        )
                        with self.assertRaises(
                            ProcessLookupError,
                            msg=f"{label}: child pid {child.pid} was not reaped after signal during Popen return",
                        ):
                            os.kill(child.pid, 0)
                        self.assertIsNotNone(child.stdin)
                        self.assertIsNotNone(child.stdout)
                        self.assertIsNotNone(child.stderr)
                        if child.stdin is not None:
                            self.assertTrue(child.stdin.closed, f"{label}: proc.stdin must be closed")
                        if child.stdout is not None:
                            self.assertTrue(child.stdout.closed, f"{label}: proc.stdout must be closed")
                        if child.stderr is not None:
                            self.assertTrue(child.stderr.closed, f"{label}: proc.stderr must be closed")
                        self.assertEqual(
                            signal.getsignal(signum),
                            expected_after,
                            f"{label}: original signal handler must be restored",
                        )
                    finally:
                        signal.signal(signal.SIGINT, orig_int)
                        signal.signal(signal.SIGTERM, orig_term)
                        for p in spawned:
                            if p.poll() is None:
                                p.kill()
                                p.wait(timeout=2.0)
                            for st in (p.stdin, p.stdout, p.stderr):
                                if st is not None and not st.closed:
                                    try:
                                        st.close()
                                    except (OSError, ValueError):
                                        pass

    def test_r14_sigint_during_thread_start_pre_ident_still_joins_worker_before_closing_pipe(self) -> None:
        """P1-2: Real SIGINT delivered during Thread.start() AFTER the native OS
        thread has launched but BEFORE ident/_started is published MUST defer
        until start() completes so cleanup joins the live worker (both
        err_reader and writer) before closing pipes — zero ValueError on closed
        files and SSH cleanly terminated & reaped."""
        self.assertIs(
            threading.current_thread(),
            threading.main_thread(),
            "real signal delivery test must run on the main thread",
        )
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            bin_dir = self._make_bin_dir(root)
            args = mod.parse_args(["--ssh-host", "example-node", "--bin-dir", str(bin_dir)])
            real_popen = subprocess.Popen
            real_start = threading.Thread.start

            for target_name in ("rk-ssh-stderr-reader", "rk-ssh-tar-writer"):
                with self.subTest(worker=target_name):
                    orig_int = signal.getsignal(signal.SIGINT)
                    orig_term = signal.getsignal(signal.SIGTERM)
                    orig_excepthook = threading.excepthook
                    spawned: list[subprocess.Popen[Any]] = []
                    timers: list[threading.Timer] = []
                    thread_exceptions: list[threading.ExceptHookArgs] = []
                    stdin_close_threads: list[str] = []
                    stderr_close_threads: list[str] = []
                    threads_seen: dict[str, threading.Thread] = {}
                    os_thread_booting = threading.Event()
                    allow_publish = threading.Event()
                    worker_published_ident = threading.Event()
                    worker_exited = threading.Event()

                    class TrackingPipe:
                        def __init__(self, real_pipe: Any, log_list: list[str]) -> None:
                            self._real = real_pipe
                            self._log = log_list

                        @property
                        def closed(self) -> bool:
                            return bool(self._real.closed)

                        def read(self, n: int = -1) -> bytes:
                            return bytes(self._real.read(n))

                        def write(self, data: bytes) -> int:
                            return int(self._real.write(data))

                        def flush(self) -> None:
                            self._real.flush()

                        def close(self) -> None:
                            self._log.append(threading.current_thread().name)
                            self._real.close()

                    def capture_excepthook(hook_args: threading.ExceptHookArgs) -> None:
                        thread_exceptions.append(hook_args)

                    def wrapping_popen(argv: list[str], **kw: Any) -> subprocess.Popen[Any]:
                        p = real_popen(
                            [sys.executable, "-I", "-B", "-c", "import time; time.sleep(60)"],
                            **kw,
                        )
                        p.stdin = TrackingPipe(p.stdin, stdin_close_threads)  # type: ignore[assignment]
                        p.stderr = TrackingPipe(p.stderr, stderr_close_threads)  # type: ignore[assignment]
                        spawned.append(p)
                        return p

                    def wrapped_start(self_t: threading.Thread) -> None:
                        threads_seen[self_t.name] = self_t
                        if self_t.name != target_name:
                            real_start(self_t)
                            return

                        orig_set_ident = self_t._set_ident  # type: ignore[attr-defined]
                        orig_wait = self_t._started.wait  # type: ignore[attr-defined]
                        orig_run = self_t.run

                        def gated_set_ident() -> None:
                            os_thread_booting.set()
                            allow_publish.wait(timeout=3.0)
                            orig_set_ident()
                            worker_published_ident.set()

                        def tracked_run() -> None:
                            try:
                                orig_run()
                            finally:
                                worker_exited.set()

                        def interrupting_wait(timeout: float | None = None) -> bool:
                            # Wait until the real native OS thread has entered
                            # _bootstrap_inner() but has NOT yet published ident
                            # or set _started.
                            self.assertTrue(
                                os_thread_booting.wait(timeout=3.0),
                                f"{target_name}: native OS thread did not begin bootstrapping",
                            )
                            self.assertIsNone(self_t.ident, f"{target_name}: expected pre-ident state")
                            self.assertFalse(
                                self_t._started.is_set(),  # type: ignore[attr-defined]
                                f"{target_name}: expected _started unset before SIGINT",
                            )
                            self.assertFalse(self_t.is_alive(), f"{target_name}: expected is_alive()==False pre-ident")
                            timer = threading.Timer(0.05, allow_publish.set)
                            timer.start()
                            timers.append(timer)
                            os.kill(os.getpid(), signal.SIGINT)
                            return bool(orig_wait(timeout))

                        self_t._set_ident = gated_set_ident  # type: ignore[attr-defined]
                        self_t.run = tracked_run  # type: ignore[method-assign]
                        self_t._started.wait = interrupting_wait  # type: ignore[attr-defined]
                        real_start(self_t)

                    def slow_stream(fileobj: Any, _bdir: pathlib.Path | None = None) -> None:
                        fileobj.write(b"Z" * (128 * 1024))

                    threading.excepthook = capture_excepthook
                    try:
                        with (
                            mock.patch.object(subprocess, "Popen", side_effect=wrapping_popen),
                            mock.patch.object(threading.Thread, "start", wrapped_start),
                            mock.patch.object(mod, "stream_stage_tar", side_effect=slow_stream),
                            mock.patch.object(sys, "stderr", io.StringIO()),
                        ):
                            with self.assertRaises(KeyboardInterrupt):
                                mod.run_remote(args, upload_kbps=16)

                        # Snapshot worker state IMMEDIATELY after run_remote()
                        # unwinds — before any delayed timer could finish!
                        published_at_exit = worker_published_ident.is_set()
                        exited_at_exit = worker_exited.is_set()
                        target_t = threads_seen.get(target_name)
                        self.assertIsNotNone(target_t)
                        alive_at_exit = target_t.is_alive() if target_t is not None else True

                        # Let any leaked thread (under mutation) finish so its
                        # ValueError: read of closed file is captured cleanly.
                        allow_publish.set()
                        worker_exited.wait(timeout=2.0)

                        self.assertEqual(
                            thread_exceptions,
                            [],
                            f"{target_name}: worker thread crashed with uncaught exception(s): "
                            + ", ".join(repr(e.exc_value) for e in thread_exceptions),
                        )
                        self.assertTrue(
                            published_at_exit,
                            f"{target_name}: Thread.start() must complete publishing ident before SIGINT unwinds",
                        )
                        self.assertTrue(
                            exited_at_exit,
                            f"{target_name}: run_remote() exited before joining live worker thread",
                        )
                        self.assertFalse(
                            alive_at_exit,
                            f"{target_name}: worker thread was still alive after run_remote() unwound",
                        )
                        self.assertEqual(len(spawned), 1)
                        child = spawned[0]
                        self.assertIsNotNone(child.poll(), f"{target_name}: SSH child must be terminated & reaped")
                        with self.assertRaises(ProcessLookupError):
                            os.kill(child.pid, 0)
                        self.assertTrue(child.stdin.closed, f"{target_name}: proc.stdin must be closed")
                        self.assertTrue(child.stdout.closed, f"{target_name}: proc.stdout must be closed")
                        self.assertTrue(child.stderr.closed, f"{target_name}: proc.stderr must be closed")
                        self.assertEqual(
                            stdin_close_threads,
                            ["rk-ssh-tar-writer"],
                            f"{target_name}: writer thread must exclusively close proc.stdin (got {stdin_close_threads})",
                        )
                        if target_name == "rk-ssh-stderr-reader":
                            self.assertTrue(
                                bool(stderr_close_threads) and stderr_close_threads[0] == "rk-ssh-stderr-reader",
                                f"err_reader must close proc.stderr before main thread touches it (got {stderr_close_threads})",
                            )
                        self.assertEqual(signal.getsignal(signal.SIGINT), orig_int)
                        self.assertEqual(signal.getsignal(signal.SIGTERM), orig_term)
                    finally:
                        allow_publish.set()
                        for tm in timers:
                            tm.cancel()
                        worker_exited.wait(timeout=2.0)
                        threading.excepthook = orig_excepthook
                        signal.signal(signal.SIGINT, orig_int)
                        signal.signal(signal.SIGTERM, orig_term)
                        for p in spawned:
                            if p.poll() is None:
                                p.kill()
                                p.wait(timeout=2.0)
                            for st in (p.stdin, p.stdout, p.stderr):
                                if st is not None and not st.closed:
                                    try:
                                        st.close()
                                    except (OSError, ValueError):
                                        pass

    def test_r14_defer_local_signals_preserves_sig_ign_child_sigmask_and_started_fallback(self) -> None:
        """Verify _defer_local_signals() leaves SIG_IGN untouched, never
        blocks SIGINT/SIGTERM in spawned children (exec resets caught handlers
        to SIG_DFL), and _thread_was_started() honors _started.is_set()."""
        orig_term = signal.getsignal(signal.SIGTERM)
        try:
            signal.signal(signal.SIGTERM, signal.SIG_IGN)
            with mod._defer_local_signals():
                self.assertEqual(signal.getsignal(signal.SIGTERM), signal.SIG_IGN)
                # Spawn a child while SIGINT is deferred and verify neither
                # SIGINT nor SIGTERM is blocked in the child's OS signal mask.
                probe = subprocess.run(
                    [
                        sys.executable,
                        "-I",
                        "-B",
                        "-c",
                        "import json, signal; "
                        "m = signal.pthread_sigmask(signal.SIG_BLOCK, set()); "
                        "print(json.dumps(sorted(int(s) for s in m)))",
                    ],
                    capture_output=True,
                    text=True,
                    timeout=5.0,
                    check=True,
                )
                blocked = set(json.loads(probe.stdout))
                self.assertNotIn(int(signal.SIGINT), blocked)
                self.assertNotIn(int(signal.SIGTERM), blocked)
            self.assertEqual(signal.getsignal(signal.SIGTERM), signal.SIG_IGN)
        finally:
            signal.signal(signal.SIGTERM, orig_term)

        # Defense-in-depth fallback: _started.is_set() alone marks thread active.
        class _FakeThread:
            ident = None

            def __init__(self, started: bool) -> None:
                self._started = threading.Event()
                if started:
                    self._started.set()

            def is_alive(self) -> bool:
                return False

        self.assertFalse(mod._thread_was_started(_FakeThread(False), False))  # type: ignore[arg-type]
        self.assertTrue(mod._thread_was_started(_FakeThread(True), False))  # type: ignore[arg-type]
        self.assertFalse(mod._thread_was_started(None, True))


class TestR15RestoreUnwind(unittest.TestCase):
    """Fail-before regression tests for Astra R14 and R15 P1s in
    _defer_local_signals._restore(): an exception raised by an
    already-restored handler (SystemExit, or InterruptedError which is an
    OSError) MUST propagate and MUST NOT leave any handler bound to the
    temporary deferring handler."""

    def test_r15_signal_during_restore_still_restores_all_remaining_handlers(self) -> None:
        """Real SIGHUP delivered immediately after SIGHUP's original handler is
        restored inside _restore() MUST unwind cleanly while STILL restoring
        SIGINT and SIGTERM (leaving none pointing at the temporary deferring
        handler), and a subsequent real SIGINT MUST raise KeyboardInterrupt."""
        if not hasattr(signal, "SIGHUP"):
            self.skipTest("SIGHUP unavailable on this platform")
        self.assertIs(
            threading.current_thread(),
            threading.main_thread(),
            "real signal delivery test must run on the main thread",
        )

        orig_int = signal.getsignal(signal.SIGINT)
        orig_term = signal.getsignal(signal.SIGTERM)
        orig_hup = signal.getsignal(signal.SIGHUP)

        def custom_int(_signum: int, _frame: Any) -> None:
            raise KeyboardInterrupt("custom SIGINT")

        def custom_term(signum: int, _frame: Any) -> None:
            raise SystemExit(128 + signum)

        def custom_hup(signum: int, _frame: Any) -> None:
            raise SystemExit(128 + signum)

        try:
            # Each SIGHUP handler variant raises an exception that _restore()
            # MUST propagate: SystemExit (BaseException) and InterruptedError
            # (an OSError subclass, which an `except OSError` would swallow,
            # leaving SIGTERM bound to the temporary deferring handler).
            def hup_exit(signum: int, _frame: Any) -> None:
                raise SystemExit(128 + signum)

            def hup_eintr(_signum: int, _frame: Any) -> None:
                raise InterruptedError("sighup")

            hup_variants: tuple[tuple[str, Any, type[BaseException]], ...] = (
                ("SystemExit", hup_exit, SystemExit),
                ("InterruptedError", hup_eintr, InterruptedError),
            )

            def check_raised(name: str, exc: BaseException | None, where: str) -> None:
                self.assertIsNotNone(exc, f"{where}: {name} raised by restored SIGHUP handler was swallowed")
                assert exc is not None
                if name == "SystemExit":
                    self.assertIsInstance(exc, SystemExit, where)
                    assert isinstance(exc, SystemExit)
                    self.assertEqual(exc.code, 128 + int(signal.SIGHUP), where)
                else:
                    self.assertIsInstance(exc, InterruptedError, where)
                    self.assertEqual(str(exc), "sighup", where)

            def check_all_restored(hup_handler: Any, where: str) -> None:
                self.assertIs(
                    signal.getsignal(signal.SIGINT),
                    custom_int,
                    f"{where}: SIGINT still pointing to temporary deferring handler",
                )
                self.assertIs(
                    signal.getsignal(signal.SIGTERM),
                    custom_term,
                    f"{where}: SIGTERM still pointing to temporary deferring handler",
                )
                self.assertIs(
                    signal.getsignal(signal.SIGHUP),
                    hup_handler,
                    f"{where}: SIGHUP handler not restored",
                )
                with self.assertRaises(KeyboardInterrupt, msg=f"{where}: real SIGINT not delivered"):
                    os.kill(os.getpid(), signal.SIGINT)

            for name, hup_handler, exc_type in hup_variants:
                # 1. Intercept the first restore of SIGHUP via signal.signal
                #    wrapper and deliver a real SIGHUP immediately after
                #    SIGHUP's original handler is restored.
                with self.subTest(mode="signal-wrapper", exc=name):
                    signal.signal(signal.SIGINT, custom_int)
                    signal.signal(signal.SIGTERM, custom_term)
                    signal.signal(signal.SIGHUP, hup_handler)
                    real_signal = signal.signal
                    hup_restore_calls = 0

                    def wrapping_signal(sig: int, handler: Any) -> Any:
                        nonlocal hup_restore_calls
                        prev = real_signal(sig, handler)
                        if sig == signal.SIGHUP and handler is hup_handler:
                            hup_restore_calls += 1
                            os.kill(os.getpid(), signal.SIGHUP)
                        return prev

                    caught: BaseException | None = None
                    with mock.patch.object(signal, "signal", side_effect=wrapping_signal):
                        try:
                            with mod._defer_local_signals():
                                pass
                        except exc_type as exc:
                            caught = exc
                    self.assertEqual(hup_restore_calls, 1)
                    check_all_restored(hup_handler, "signal-wrapper")
                    check_raised(name, caught, "signal-wrapper")

                # 2. Deliver a real SIGHUP at EVERY opcode/line/return event
                #    inside _restore() (including recursive frames) once
                #    SIGHUP's original handler is back in place. os.kill()
                #    runs the handler synchronously, so the handler's
                #    exception is injected at exactly that opcode, e.g. just
                #    before `signal.signal(SIGTERM, prev)` executes.
                fired_points = 0
                target_step = 0
                while True:
                    self.assertLess(target_step, 4096, "opcode sweep failed to terminate")
                    signal.signal(signal.SIGINT, custom_int)
                    signal.signal(signal.SIGTERM, custom_term)
                    signal.signal(signal.SIGHUP, hup_handler)
                    seen = 0
                    fired = False

                    def trace_restore(frame: Any, event: str, _arg: Any) -> Any:
                        nonlocal seen, fired
                        if frame.f_code.co_name != "_restore":
                            return None
                        if event == "call":
                            frame.f_trace_opcodes = True
                        if not fired and signal.getsignal(signal.SIGHUP) is hup_handler:
                            if seen == target_step:
                                fired = True
                                os.kill(os.getpid(), signal.SIGHUP)
                            seen += 1
                        return trace_restore

                    where = f"{name} opcode step {target_step}"
                    with self.subTest(mode="post-restore-opcode", exc=name, step=target_step):
                        caught = None
                        sys.settrace(trace_restore)
                        try:
                            with mod._defer_local_signals():
                                pass
                        except exc_type as exc:
                            caught = exc
                        finally:
                            sys.settrace(None)
                        if fired:
                            fired_points += 1
                        check_all_restored(hup_handler, where)
                        if fired:
                            check_raised(name, caught, where)
                        else:
                            self.assertIsNone(caught, where)
                    if not fired:
                        break
                    target_step += 1

                self.assertGreater(
                    fired_points,
                    8,
                    f"{name}: expected many post-SIGHUP-restore opcode boundaries inside _restore()",
                )

            # 3. Verify __enter__ restores any already-installed handlers via
            #    _restore() when a real SIGHUP interrupts __enter__ mid-install.
            with self.subTest(mode="enter-partial-unwind"):
                signal.signal(signal.SIGINT, custom_int)
                signal.signal(signal.SIGTERM, custom_term)
                signal.signal(signal.SIGHUP, custom_hup)
                real_signal = signal.signal

                def interrupting_enter_signal(sig: int, handler: Any) -> Any:
                    if sig == signal.SIGHUP and handler is not custom_hup:
                        os.kill(os.getpid(), signal.SIGHUP)
                    return real_signal(sig, handler)

                with mock.patch.object(signal, "signal", side_effect=interrupting_enter_signal):
                    with self.assertRaises(SystemExit) as ctx:
                        with mod._defer_local_signals():
                            pass
                self.assertEqual(ctx.exception.code, 128 + int(signal.SIGHUP))
                self.assertIs(signal.getsignal(signal.SIGINT), custom_int)
                self.assertIs(signal.getsignal(signal.SIGTERM), custom_term)
                self.assertIs(signal.getsignal(signal.SIGHUP), custom_hup)
                with self.assertRaises(KeyboardInterrupt):
                    os.kill(os.getpid(), signal.SIGINT)
        finally:
            sys.settrace(None)
            signal.signal(signal.SIGINT, orig_int)
            signal.signal(signal.SIGTERM, orig_term)
            signal.signal(signal.SIGHUP, orig_hup)


if __name__ == "__main__":
    unittest.main()
