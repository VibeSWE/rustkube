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
import signal
import subprocess
import sys
import tarfile
import tempfile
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

    streams = {
        kind: {"list_rv": str(base_rv), "opened_mono": m_start - 0.05, "end": "stopped", "ended_mono": m_start + duration + 0.1}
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
        "saving to '/srv/www/.fetch'\n"
        ".fetch               100% |********************************|     2  0:00:00 ETA\n"
        "'/srv/www/.fetch' saved\n"
    )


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
        "chart": {"name": "rk-two-tier", "version": "0.1.0", "message": "v1", "image": "x", "token": TOKEN, "cluster_domain": CLUSTER_DOMAIN},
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
                    "body": body,
                    "frontend_pod_ip": POD_IP_FRONTEND,
                    "connect": {"status": 200, "body": wget_connect_text()},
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
            dep_ev = [e for e in events if e["kind"] == "deployments" and e["object"]["metadata"]["name"] == f"{REL}-frontend"][-1]
            dep_ev["object"]["status"]["conditions"][0]["lastTransitionTime"] = ts(ev["install"]["cmd"]["t_end"] + 2.0)
            self.assert_only_fails(ev, "install-wait-observes-readiness", "after helm exited")

    def test_install_rollout_complete_after_deployed_secret_rv_fails(self) -> None:
        """Helm wrote status=deployed BEFORE the frontend Deployment rolled out (server rv order)."""
        for slot in mod.HELM_SLOTS:
            ev = good_evidence(slot)
            events = ev["install"]["rollout"]["events"]
            sec_ev = [e for e in events if e["kind"] == "secrets"][-1]
            dep_ev = [e for e in events if e["kind"] == "deployments" and e["object"]["metadata"]["name"] == f"{REL}-frontend"][-1]
            # Swap their resourceVersions so deployed secret commits before frontend Deployment is ready.
            dep_ev["rv"], sec_ev["rv"] = str(int(sec_ev["rv"]) + 1), dep_ev["rv"]
            self.assert_only_fails(ev, "install-wait-observes-readiness", "--wait returned early")

    def test_install_rollout_observed_after_client_clock_tolerance_fails(self) -> None:
        ev = good_evidence("4")
        events = ev["install"]["rollout"]["events"]
        dep_ev = [e for e in events if e["kind"] == "deployments" and e["object"]["metadata"]["name"] == f"{REL}-frontend"][-1]
        dep_ev["t_mono"] = ev["install"]["cmd"]["m_end"] + mod.WATCH_DELIVERY_TOLERANCE_S + 0.5
        self.assert_only_fails(ev, "install-wait-observes-readiness", "after helm exited (tolerance")

    def test_upgrade_returns_while_revision_1_still_current_fails(self) -> None:
        """Reviewer's exact mutation: revision 1 is still current at `upgrade --wait` exit."""
        for slot in mod.HELM_SLOTS:
            ev = good_evidence(slot)
            events = ev["upgrade"]["rollout"]["events"]
            # Remove the Deployment MODIFIED events that complete revision 2 (settled snapshot still looks healthy).
            ev["upgrade"]["rollout"]["events"] = [
                e for e in events if not (e["kind"] == "deployments" and e["object"]["metadata"]["annotations"].get(mod.REVISION_ANNOTATION) == "2")
            ]
            self.assert_only_fails(ev, "upgrade-wait-observes-readiness", "was not rolled out when the watch stopped")

    def test_upgrade_deployed_rv_before_revision_2_ready_fails(self) -> None:
        ev = good_evidence("4")
        events = ev["upgrade"]["rollout"]["events"]
        sec_ev = [e for e in events if e["kind"] == "secrets"][-1]
        dep_ev = [e for e in events if e["kind"] == "deployments" and e["object"]["metadata"]["name"] == f"{REL}-backend"][-1]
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
        dep_ev = [e for e in events if e["kind"] == "deployments" and e["object"]["metadata"]["name"] == f"{REL}-frontend"][-1]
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
            dep_ev = [e for e in events if e["kind"] == "deployments" and e["object"]["metadata"]["name"] == f"{REL}-backend"][-1]["object"]
            rs_ev = [e for e in events if e["kind"] == "replicasets" and e["object"]["metadata"]["name"].startswith(f"{REL}-backend-")][-1]["object"]
            pod_ev = [e for e in events if e["kind"] == "pods" and e["object"]["metadata"]["name"].startswith(f"{REL}-backend-")][-1]["object"]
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
        dep_ev = [e for e in events if e["kind"] == "deployments" and e["object"]["metadata"]["name"] == f"{REL}-frontend"][-1]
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
            ev["cross_pod"]["observed"]["install"]["connect"]["body"] = wget_connect_text(ip=POD_IP_BACKEND)
            got = failed(ev)
            self.assertEqual(sorted(got), [self.CHECK], got)
            joined = " | ".join(got[self.CHECK])
            self.assertIn(f"not to the backend Service ClusterIP {BACKEND_CLUSTER_IP}:{BACKEND_PORT}", joined)
            self.assertIn(f"backend pod IP {POD_IP_BACKEND} directly", joined)

    def test_relative_dns_name_without_trailing_dot_fails(self) -> None:
        ev = good_evidence("4")
        rel_host = BACKEND_HOST.rstrip(".")
        ev["cross_pod"]["observed"]["upgrade"]["connect"]["body"] = wget_connect_text(host=rel_host)
        self.assert_only_fails(ev, self.CHECK, "want the absolute Service name")

    def test_missing_connect_record_or_wrong_port_or_mismatched_snapshot_ip_fails(self) -> None:
        ev = good_evidence("3")
        ev["cross_pod"]["observed"]["install"]["connect"] = {"status": 404, "body": "Not Found"}
        self.assert_only_fails(ev, self.CHECK, "did not record the address its fetch connected to")

        ev = good_evidence("3")
        ev["cross_pod"]["observed"]["rollback"]["connect"]["body"] = wget_connect_text(port=9090)
        self.assert_only_fails(ev, self.CHECK, f"connected to {BACKEND_CLUSTER_IP}:9090")

        ev = good_evidence("4")
        ev["cross_pod"]["observed"]["install"]["backend_service"]["cluster_ip"] = "10.96.0.99"
        ev["cross_pod"]["observed"]["install"]["connect"]["body"] = wget_connect_text(ip="10.96.0.99")
        self.assert_only_fails(ev, self.CHECK, "differs from snapshot spec.clusterIP")

        ev = good_evidence("3")
        ev["cross_pod"]["observed"]["upgrade"]["body"] = "v1"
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
                    return cmd(tool, *args, stdout="created\n")
                if step == "cluster-dns/created":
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
        self.assertEqual([c[0] for c in calls], ["kubectl", "kubectl", "kubectl"])
        self.assertEqual(calls[0][1][:2], ["get", "-f"])
        self.assertIn("--ignore-not-found", calls[0][1])
        self.assertEqual(calls[1][1][:2], ["create", "-f"])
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
            node = mod.Node(str(run_parent), str(cg_root), str(ip_fwd), str(mountinfo), anchor=str(root), note_dir=str(run_parent))
            run = mod.LocalRun(args, node, trusted_uids=frozenset({0, os.geteuid()}))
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

    def test_remote_stage_script_rejects_symlink_and_world_writable_ancestors(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            os.chmod(root, 0o755)
            # Only run when ancestors above td (like /tmp) pass the script's own trust rule.
            good_parent = root / "stage-parent"
            proc = subprocess.run(["sh", "-c", mod.remote_stage_script(str(good_parent))], capture_output=True, text=True, check=False)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            created, stage_dir = mod.parse_stage_output(proc.stdout, str(good_parent))
            self.assertTrue(created)
            self.assertTrue(pathlib.Path(stage_dir).is_dir())
            self.assertEqual(os.stat(stage_dir).st_mode & 0o777, 0o700)

            # Symlink ancestor must be refused BEFORE mkdir.
            link = root / "sym"
            link.symlink_to(good_parent)
            bad_target = link / "sub"
            proc2 = subprocess.run(["sh", "-c", mod.remote_stage_script(str(bad_target))], capture_output=True, text=True, check=False)
            self.assertNotEqual(proc2.returncode, 0)
            self.assertFalse((good_parent / "sub").exists())

            # World-writable ancestor must be refused BEFORE mkdir.
            ww = root / "ww"
            ww.mkdir()
            os.chmod(ww, 0o777)
            proc3 = subprocess.run(["sh", "-c", mod.remote_stage_script(str(ww / "sub"))], capture_output=True, text=True, check=False)
            self.assertNotEqual(proc3.returncode, 0)
            self.assertFalse((ww / "sub").exists())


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
        # Frontend readiness probe records wget's connection address and uses an absolute DNS name.
        frontend = templates["frontend.yaml"]
        probe = frontend[frontend.index("readinessProbe:") : frontend.index("volumeMounts:")]
        self.assertIn('wget -T 2 -O /srv/www/.fetch "${BACKEND_URL}/${TOKEN}/message" 2>/srv/www/.connect', probe)
        self.assertIn("mv /srv/www/.connect /srv/www/backend-connect", probe)
        self.assertIn("mv /srv/www/.fetch /srv/www/backend-message", probe)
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
