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
import signal
import stat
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

    def test_remote_stage_script_rejects_symlink_and_world_writable_ancestors(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            os.chmod(root, 0o755)
            # Only run when ancestors above td (like /tmp) pass the script's own trust rule.
            good_parent = root / "stage-parent"
            proc = subprocess.run(["sh", "-c", mod.remote_stage_script(str(good_parent))], capture_output=True, text=True, check=False)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            staged = mod.parse_stage_output(proc.stdout, str(good_parent))
            self.assertTrue(staged["parent_created"])
            stage_dir = staged["stage_dir"]
            self.assertTrue(pathlib.Path(stage_dir).is_dir())
            st_s = os.lstat(stage_dir)
            st_p = os.lstat(good_parent)
            self.assertEqual(stat.S_IMODE(st_s.st_mode), 0o700)
            self.assertEqual(staged["stage_id"], f"{st_s.st_dev}:{st_s.st_ino}")
            self.assertEqual(staged["parent_id"], f"{st_p.st_dev}:{st_p.st_ino}")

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
        argv = mod.remote_argv(self.args("--ssh-host", "example-node", "--work-dir", "/tmp/w", "--helm", "4"), "/tmp/w/" + mod.RUN_DIR_PREFIX + "stage-x")
        self.assertEqual(argv[:4], ["sudo", "python3", "/tmp/w/rk-helm-run-stage-x/tools/helm-chart-installs/test_helm_chart_installs.py", "--node-local"])
        self.assertEqual(argv[argv.index("--bin-dir") + 1], "/tmp/w/rk-helm-run-stage-x/bin")
        self.assertEqual(argv[argv.index("--helm") + 1], "4")
        self.assertNotIn("--fake-runtime", argv)
        script = mod.remote_stage_script("/tmp/w")
        self.assertIn(mod.RUN_DIR_PREFIX + "stage-", script)
        self.assertIn('mkdir -m 0700 -- "$target"', script)
        self.assertIn("umask 077", script)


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
            stage_dir = f"/tmp/w/{mod.RUN_DIR_PREFIX}stage-abcdef1234"
            pass_json = json.dumps({"gate": mod.GATE, "mode": mod.MODE_REAL, "status": "PASS", "failures": [], "teardown": {}})
            calls: list[list[str]] = []

            def fake_run(argv: list[str], *a: Any, **kw: Any) -> subprocess.CompletedProcess[Any]:
                calls.append(argv)
                if argv[0] == "scp":
                    return subprocess.CompletedProcess(argv, 0, "", "")
                remote_cmd = argv[-1]
                if "trap cleanup EXIT;" in remote_cmd:
                    return subprocess.CompletedProcess(argv, 0, f"0 {stage_dir} 10:20 10:15\n".encode(), b"")
                if "tar -xzf" in remote_cmd or "chmod 0700" in remote_cmd:
                    return subprocess.CompletedProcess(argv, 0, b"", b"")
                if "--node-local" in remote_cmd:
                    return subprocess.CompletedProcess(argv, 0, pass_json, "")
                # Cleanup command fails!
                return subprocess.CompletedProcess(argv, 1, b"", b"stage dir identity changed (not touched)\n")

            with (
                mock.patch.object(mod, "make_stage_name", return_value=f"{mod.RUN_DIR_PREFIX}stage-abcdef1234"),
                mock.patch.object(subprocess, "run", side_effect=fake_run),
            ):
                report = mod.run_remote(args)
            self.assertEqual(report["status"], "FAIL")
            self.assertTrue(any("remote staging cleanup failed" in f for f in report["failures"]), report["failures"])
            rec = report["teardown"].get("remote_staging_cleanup") or {}
            self.assertIs(rec.get("ok"), False)
            self.assertTrue(rec.get("recovery_note") and pathlib.Path(rec["recovery_note"]).is_file())
            if rec.get("recovery_note"):
                pathlib.Path(rec["recovery_note"]).unlink(missing_ok=True)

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

    def test_r3_extra_remote_cleanup_script_verifies_identities_and_removal(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            os.chmod(root, 0o755)

            # 1. Normal default cleanup removes stage_dir and parent_dir.
            p1 = root / "p1"
            tok1 = mod.make_stage_token()
            st_proc = subprocess.run(
                ["sh", "-c", mod.remote_stage_script(str(p1), stage_token=tok1)], capture_output=True, text=True, check=False
            )
            self.assertEqual(st_proc.returncode, 0, st_proc.stderr)
            info1 = mod.parse_stage_output(st_proc.stdout, str(p1))
            cl1 = mod.remote_cleanup_script(
                info1["stage_dir"], info1["stage_id"], str(p1), info1["parent_id"], remove_parent=True, use_sudo=False, stage_token=tok1
            )
            r1 = subprocess.run(["sh", "-c", cl1], capture_output=True, text=True, check=False)
            self.assertEqual(r1.returncode, 0, r1.stderr)
            self.assertFalse(p1.exists())

            # 2. Replaced stage_dir is NOT deleted and returns non-zero.
            p2 = root / "p2"
            tok2 = mod.make_stage_token()
            st_proc2 = subprocess.run(
                ["sh", "-c", mod.remote_stage_script(str(p2), stage_token=tok2)], capture_output=True, text=True, check=False
            )
            info2 = mod.parse_stage_output(st_proc2.stdout, str(p2))
            sd2 = pathlib.Path(info2["stage_dir"])
            moved2 = root / "moved-sd2"
            repl2 = root / "repl-sd2"
            repl2.mkdir()
            (repl2 / "victim.txt").write_text("keep", encoding="utf-8")
            sd2.rename(moved2)
            repl2.rename(sd2)
            cl2 = mod.remote_cleanup_script(
                info2["stage_dir"], info2["stage_id"], str(p2), info2["parent_id"], remove_parent=True, use_sudo=False, stage_token=tok2
            )
            r2 = subprocess.run(["sh", "-c", cl2], capture_output=True, text=True, check=False)
            self.assertNotEqual(r2.returncode, 0)
            self.assertIn("identity changed", r2.stderr)
            self.assertTrue((sd2 / "victim.txt").exists())

            # 3. Explicit caller parent (remove_parent=False) preserves parent_dir.
            p3 = root / "p3"
            tok3 = mod.make_stage_token()
            st_proc3 = subprocess.run(
                ["sh", "-c", mod.remote_stage_script(str(p3), stage_token=tok3)], capture_output=True, text=True, check=False
            )
            info3 = mod.parse_stage_output(st_proc3.stdout, str(p3))
            cl3 = mod.remote_cleanup_script(
                info3["stage_dir"], info3["stage_id"], str(p3), info3["parent_id"], remove_parent=False, use_sudo=False, stage_token=tok3
            )
            r3 = subprocess.run(["sh", "-c", cl3], capture_output=True, text=True, check=False)
            self.assertEqual(r3.returncode, 0, r3.stderr)
            self.assertFalse(pathlib.Path(info3["stage_dir"]).exists())
            self.assertTrue(p3.is_dir())
            self.assertEqual(list(p3.iterdir()), [], "no stray parent marker left when remove_parent=False")

            # 4. Non-empty default parent fails rmdir with non-zero and preserves STAGE_REMOVED marker.
            p4 = root / "p4"
            tok4 = mod.make_stage_token()
            st_proc4 = subprocess.run(
                ["sh", "-c", mod.remote_stage_script(str(p4), stage_token=tok4)], capture_output=True, text=True, check=False
            )
            info4 = mod.parse_stage_output(st_proc4.stdout, str(p4))
            (p4 / "stray").write_text("x", encoding="utf-8")
            cl4 = mod.remote_cleanup_script(
                info4["stage_dir"], info4["stage_id"], str(p4), info4["parent_id"], remove_parent=True, use_sudo=False, stage_token=tok4
            )
            r4 = subprocess.run(["sh", "-c", cl4], capture_output=True, text=True, check=False)
            self.assertNotEqual(r4.returncode, 0)
            self.assertIn("failed to remove work dir", r4.stderr)
            self.assertIn("is not empty", r4.stderr)
            pm4 = p4 / mod.parent_marker_name(tok4)
            self.assertEqual(pm4.read_text(encoding="utf-8").strip(), f"{tok4} {info4['parent_id']} STAGE_REMOVED")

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

    # --- P1-3: SSH staging path with spaces + rollback on partial failure ---

    def test_r4_p1_3_remote_stage_handles_spaces_and_rolls_back_partial_failure(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            os.chmod(root, 0o755)
            spaced_parent = root / "helm test"

            # 1. Staging under a path with spaces parses cleanly and cleans up cleanly.
            spaced_tok = mod.make_stage_token()
            st_proc = subprocess.run(
                ["sh", "-c", mod.remote_stage_script(str(spaced_parent), stage_token=spaced_tok)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(st_proc.returncode, 0, st_proc.stderr)
            info = mod.parse_stage_output(st_proc.stdout, str(spaced_parent))
            self.assertTrue(info["parent_created"])
            self.assertTrue(info["stage_dir"].startswith(str(spaced_parent) + "/"))
            self.assertTrue(pathlib.Path(info["stage_dir"]).is_dir())

            # Also verify literal `/tmp/helm test` parses cleanly.
            lit = mod.parse_stage_output(f"0 /tmp/helm test/{mod.RUN_DIR_PREFIX}stage-1234567890 10:20 10:15\n", "/tmp/helm test")
            self.assertEqual(lit["stage_dir"], f"/tmp/helm test/{mod.RUN_DIR_PREFIX}stage-1234567890")
            self.assertEqual(lit["stage_id"], "10:20")
            self.assertEqual(lit["parent_id"], "10:15")

            cl = mod.remote_cleanup_script(
                info["stage_dir"],
                info["stage_id"],
                str(spaced_parent),
                info["parent_id"],
                remove_parent=True,
                use_sudo=False,
                stage_token=spaced_tok,
            )
            cl_proc = subprocess.run(["sh", "-c", cl], capture_output=True, text=True, check=False)
            self.assertEqual(cl_proc.returncode, 0, cl_proc.stderr)
            self.assertFalse(spaced_parent.exists())

            # 2. Partial acquisition failure after mkdir + mktemp must roll back both stage dir and created parent!
            fake_bin = root / "fake-bin"
            fake_bin.mkdir(mode=0o755)
            fail_chmod = fake_bin / "chmod"
            fail_chmod.write_text("#!/bin/sh\necho simulated-chmod-fail >&2\nexit 17\n", encoding="utf-8")
            os.chmod(fail_chmod, 0o755)
            env = {**os.environ, "PATH": f"{fake_bin}:{os.environ.get('PATH', '')}"}

            p_new = root / "partial new"
            fail_proc = subprocess.run(["sh", "-c", mod.remote_stage_script(str(p_new))], capture_output=True, text=True, env=env, check=False)
            self.assertNotEqual(fail_proc.returncode, 0)
            self.assertFalse(p_new.exists(), "newly created parent + stage dir must be rolled back on partial failure")

            # 3. When parent already existed, partial failure rolls back stage dir and leaves parent empty & intact.
            p_existing = root / "partial existing"
            p_existing.mkdir(mode=0o700)
            fail_proc2 = subprocess.run(["sh", "-c", mod.remote_stage_script(str(p_existing))], capture_output=True, text=True, env=env, check=False)
            self.assertNotEqual(fail_proc2.returncode, 0)
            self.assertTrue(p_existing.is_dir())
            self.assertEqual(list(p_existing.iterdir()), [], "stage dir must be rolled back on partial failure")

    # --- P1-4: remote_cleanup_script must ALWAYS verify parent (dev, ino) even when remove_parent=False ---

    def test_r4_p1_4_remote_cleanup_fails_when_explicit_work_dir_renamed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            os.chmod(root, 0o755)

            # Case A: explicit work-dir is renamed (with stage inside) so old path is absent.
            p_exp = root / "explicit-work"
            p_exp.mkdir(mode=0o700)
            st_proc = subprocess.run(["sh", "-c", mod.remote_stage_script(str(p_exp))], capture_output=True, text=True, check=False)
            self.assertEqual(st_proc.returncode, 0, st_proc.stderr)
            info = mod.parse_stage_output(st_proc.stdout, str(p_exp))
            moved = root / "explicit-work-renamed"
            p_exp.rename(moved)

            cl = mod.remote_cleanup_script(
                info["stage_dir"], info["stage_id"], str(p_exp), info["parent_id"], remove_parent=False, use_sudo=False
            )
            r = subprocess.run(["sh", "-c", cl], capture_output=True, text=True, check=False)
            self.assertNotEqual(r.returncode, 0, "cleanup MUST fail when explicit work-dir was renamed away")
            self.assertTrue((moved / pathlib.Path(info["stage_dir"]).name).is_dir())

            # Case B: replacement directory is placed at the original explicit work-dir path.
            p_exp.mkdir(mode=0o700)
            (p_exp / "victim.txt").write_text("keep", encoding="utf-8")
            r2 = subprocess.run(["sh", "-c", cl], capture_output=True, text=True, check=False)
            self.assertNotEqual(r2.returncode, 0, "cleanup MUST fail when explicit work-dir identity changed")
            self.assertIn("identity changed", r2.stderr)
            self.assertTrue((p_exp / "victim.txt").exists())

    # --- P1-5: Recovery note undo command must check (dev, ino) and preserve SSH options/config ---

    def test_r4_p1_5_recovery_note_undo_checks_dev_ino_and_uses_ssh_config(self) -> None:
        import shlex as _shlex

        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            os.chmod(root, 0o755)
            bin_dir = root / "bin"
            bin_dir.mkdir()
            for b in mod.cds.REQUIRED_BINS:
                (bin_dir / b).write_text("", encoding="utf-8")
            work_dir = root / "work"
            work_dir.mkdir(mode=0o700)
            st_proc = subprocess.run(["sh", "-c", mod.remote_stage_script(str(work_dir))], capture_output=True, text=True, check=False)
            self.assertEqual(st_proc.returncode, 0, st_proc.stderr)
            info = mod.parse_stage_output(st_proc.stdout, str(work_dir))

            ssh_cfg = str(root / "custom_ssh_config")
            args = mod.parse_args(
                ["--ssh-host", "example-node", "--ssh-config", ssh_cfg, "--bin-dir", str(bin_dir), "--work-dir", str(work_dir)]
            )
            pass_json = json.dumps({"gate": mod.GATE, "mode": mod.MODE_REAL, "status": "PASS", "failures": [], "teardown": {}})

            def fake_run(argv: list[str], *a: Any, **kw: Any) -> subprocess.CompletedProcess[Any]:
                if argv[0] == "scp":
                    return subprocess.CompletedProcess(argv, 0, "", "")
                remote_cmd = argv[-1]
                if "trap cleanup EXIT;" in remote_cmd:
                    return subprocess.CompletedProcess(argv, 0, st_proc.stdout.encode(), b"")
                if "tar -xzf" in remote_cmd or "chmod 0700" in remote_cmd:
                    return subprocess.CompletedProcess(argv, 0, b"", b"")
                if "--node-local" in remote_cmd:
                    return subprocess.CompletedProcess(argv, 0, pass_json, "")
                return subprocess.CompletedProcess(argv, 1, b"", b"stage dir identity changed (not touched)\n")

            with (
                mock.patch.object(mod, "make_stage_name", return_value=pathlib.Path(info["stage_dir"]).name),
                mock.patch.object(subprocess, "run", side_effect=fake_run),
            ):
                report = mod.run_remote(args)

            rec = report["teardown"]["remote_staging_cleanup"]
            note_path = pathlib.Path(rec["recovery_note"])
            try:
                note_text = note_path.read_text(encoding="utf-8")
            finally:
                note_path.unlink(missing_ok=True)

            undo_lines = [line[len("undo: ") :] for line in note_text.splitlines() if line.startswith("undo: ")]
            self.assertEqual(len(undo_lines), 1, note_text)
            undo_argv = _shlex.split(undo_lines[0])
            expected_ssh = mod.cds.build_ssh_base_cmd("example-node", ssh_cfg)
            self.assertEqual(undo_argv[:-1], expected_ssh, "undo command must preserve exact SSH options and -F ssh_config")
            remote_script = undo_argv[-1]
            # Must verify BOTH stage and parent dev:ino identities before any rm!
            self.assertIn("stat -c", remote_script)
            self.assertIn(info["stage_id"], remote_script)
            self.assertIn(info["parent_id"], remote_script)

            # Execute the undo remote script (without sudo) against a replacement directory:
            # it MUST refuse to delete the replacement directory!
            sd = pathlib.Path(info["stage_dir"])
            moved = root / "moved-stage"
            repl = root / "repl-stage"
            repl.mkdir()
            (repl / "victim.txt").write_text("must-survive", encoding="utf-8")
            sd.rename(moved)
            repl.rename(sd)
            unpriv_script = remote_script.replace("sudo sh -c ", "sh -c ")
            exec_res = subprocess.run(["sh", "-c", unpriv_script], capture_output=True, text=True, check=False)
            self.assertNotEqual(exec_res.returncode, 0, "undo command must refuse replacement directory")
            self.assertTrue((sd / "victim.txt").exists(), "undo command MUST NOT delete replacement directory!")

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

    def test_r4_p1_3_run_remote_with_spaced_work_dir_cleans_up_staged_dir(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            bin_dir = root / "bin"
            bin_dir.mkdir()
            for b in mod.cds.REQUIRED_BINS:
                (bin_dir / b).write_text("", encoding="utf-8")
            work_dir = "/tmp/helm test"
            stage_dir = f"{work_dir}/{mod.RUN_DIR_PREFIX}stage-abcdef1234"
            args = mod.parse_args(["--ssh-host", "example-node", "--bin-dir", str(bin_dir), "--work-dir", work_dir])
            pass_json = json.dumps({"gate": mod.GATE, "mode": mod.MODE_REAL, "status": "PASS", "failures": [], "teardown": {}})
            cleanup_cmds: list[str] = []

            def fake_run(argv: list[str], *a: Any, **kw: Any) -> subprocess.CompletedProcess[Any]:
                if argv[0] == "scp":
                    return subprocess.CompletedProcess(argv, 0, "", "")
                remote_cmd = argv[-1]
                if "trap cleanup EXIT;" in remote_cmd:
                    return subprocess.CompletedProcess(argv, 0, f"0 {stage_dir} 10:20 10:15\n".encode(), b"")
                if "tar -xzf" in remote_cmd or "chmod 0700" in remote_cmd:
                    return subprocess.CompletedProcess(argv, 0, b"", b"")
                if "--node-local" in remote_cmd:
                    return subprocess.CompletedProcess(argv, 0, pass_json, "")
                cleanup_cmds.append(remote_cmd)
                return subprocess.CompletedProcess(argv, 0, b"", b"")

            with (
                mock.patch.object(mod, "make_stage_name", return_value=f"{mod.RUN_DIR_PREFIX}stage-abcdef1234"),
                mock.patch.object(subprocess, "run", side_effect=fake_run),
            ):
                report = mod.run_remote(args)
            self.assertEqual(report["status"], "PASS", report)
            self.assertEqual(len(cleanup_cmds), 1)
            self.assertIn("'/tmp/helm test'", cleanup_cmds[0])
            self.assertIn(f"'{stage_dir}'", cleanup_cmds[0])
            self.assertIs(report["teardown"]["remote_staging_cleanup"]["ok"], True)


class TestR5ReviewFindings(unittest.TestCase):
    """Fail-before regression tests for the 2 P1 findings from Astra R4 review."""

    def _make_bin_dir(self, root: pathlib.Path) -> pathlib.Path:
        bin_dir = root / "bin"
        bin_dir.mkdir(exist_ok=True)
        for b in mod.cds.REQUIRED_BINS:
            (bin_dir / b).write_text("", encoding="utf-8")
        return bin_dir

    def _extract_note_path(self, text: str) -> pathlib.Path:
        m = re.search(r"recovery note: ([^\s)]+)", text)
        if m is None:
            self.fail(f"expected recovery note path in: {text!r}")
        return pathlib.Path(m.group(1))

    # --- P1-1: Missing stage directory during cleanup must fail and write a recovery note ---

    def test_r5_p1_1_missing_stage_dir_during_cleanup_fails_and_writes_recovery_note(self) -> None:
        import shlex as _shlex

        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            os.chmod(root, 0o755)
            bin_dir = self._make_bin_dir(root)

            # Part A: direct remote_cleanup_script check for both remove_parent=False and remove_parent=True.
            for remove_parent in (False, True):
                work_dir = root / f"work-rp-{int(remove_parent)}"
                work_dir.mkdir(mode=0o700)
                tok_rp = mod.make_stage_token()
                st_proc = subprocess.run(
                    ["sh", "-c", mod.remote_stage_script(str(work_dir), stage_token=tok_rp)],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(st_proc.returncode, 0, st_proc.stderr)
                info = mod.parse_stage_output(st_proc.stdout, str(work_dir))
                sd = pathlib.Path(info["stage_dir"])
                moved = work_dir / "renamed-stage-no-replacement"
                sd.rename(moved)

                cl = mod.remote_cleanup_script(
                    info["stage_dir"],
                    info["stage_id"],
                    str(work_dir),
                    info["parent_id"],
                    remove_parent=remove_parent,
                    use_sudo=False,
                    stage_token=tok_rp,
                )
                r = subprocess.run(["sh", "-c", cl], capture_output=True, text=True, check=False)
                self.assertNotEqual(r.returncode, 0, f"cleanup MUST fail when stage dir is missing (remove_parent={remove_parent})")
                self.assertTrue(r.stderr.strip(), "stderr must explain why cleanup failed")
                self.assertIn("missing", r.stderr)
                self.assertIn(info["stage_id"], r.stderr)
                self.assertTrue(work_dir.is_dir(), "parent dir must not be removed when stage dir is missing")
                self.assertTrue(moved.is_dir(), "renamed stage dir must remain untouched")

            # Part B: run_remote() teardown path with explicit --work-dir where stage dir is renamed away.
            exp_work = root / "explicit-work"
            exp_work.mkdir(mode=0o700)
            ssh_cfg = str(root / "ssh_cfg")
            args = mod.parse_args(
                ["--ssh-host", "example-node", "--ssh-config", ssh_cfg, "--bin-dir", str(bin_dir), "--work-dir", str(exp_work)]
            )
            pass_json = json.dumps({"gate": mod.GATE, "mode": mod.MODE_REAL, "status": "PASS", "failures": [], "teardown": {}})
            staged_holder: dict[str, Any] = {}
            moved_stage = exp_work / "stage-renamed-away"
            real_run = subprocess.run

            def fake_run(argv: list[str], *a: Any, **kw: Any) -> subprocess.CompletedProcess[Any]:
                if argv[0] == "scp":
                    return subprocess.CompletedProcess(argv, 0, "", "")
                remote_cmd = argv[-1]
                if "trap cleanup EXIT;" in remote_cmd:
                    real = real_run(["sh", "-c", remote_cmd], capture_output=True, check=False)
                    staged_holder["info"] = mod.parse_stage_output(real.stdout.decode("utf-8"), str(exp_work))
                    return subprocess.CompletedProcess(argv, real.returncode, real.stdout, real.stderr)
                if "tar -xzf" in remote_cmd or "chmod 0700" in remote_cmd:
                    return subprocess.CompletedProcess(argv, 0, b"", b"")
                if "--node-local" in remote_cmd:
                    pathlib.Path(staged_holder["info"]["stage_dir"]).rename(moved_stage)
                    return subprocess.CompletedProcess(argv, 0, pass_json, "")
                # Real cleanup script executed locally (without sudo).
                unpriv = remote_cmd.replace("sudo sh -c ", "sh -c ")
                real = real_run(["sh", "-c", unpriv], capture_output=True, check=False)
                return subprocess.CompletedProcess(argv, real.returncode, real.stdout, real.stderr)

            with mock.patch.object(subprocess, "run", side_effect=fake_run):
                report = mod.run_remote(args)

            self.assertEqual(report["status"], "FAIL", report)
            self.assertTrue(any("remote staging cleanup failed" in f for f in report["failures"]), report["failures"])
            rec = report["teardown"]["remote_staging_cleanup"]
            self.assertIs(rec["ok"], False)
            self.assertIn("missing", rec["error"])
            self.assertIn(staged_holder["info"]["stage_id"], rec["error"])
            note_path = pathlib.Path(rec["recovery_note"])
            try:
                self.assertTrue(note_path.is_file())
                self.assertEqual(stat.S_IMODE(os.lstat(note_path).st_mode), 0o600)
                note_text = note_path.read_text(encoding="utf-8")
            finally:
                note_path.unlink(missing_ok=True)
            self.assertIn(staged_holder["info"]["stage_id"], note_text)
            self.assertIn(staged_holder["info"]["parent_id"], note_text)
            self.assertIn(staged_holder["info"]["stage_dir"], note_text)

            # Verify the recorded undo command refuses a replacement dir and cleans up cleanly if moved back.
            undo_lines = [line[len("undo: ") :] for line in note_text.splitlines() if line.startswith("undo: ")]
            self.assertEqual(len(undo_lines), 1, note_text)
            undo_argv = _shlex.split(undo_lines[0])
            self.assertEqual(undo_argv[:-1], mod.cds.build_ssh_base_cmd("example-node", ssh_cfg))
            undo_unpriv = undo_argv[-1].replace("sudo sh -c ", "sh -c ")

            repl = pathlib.Path(staged_holder["info"]["stage_dir"])
            repl.mkdir(mode=0o700)
            (repl / "victim.txt").write_text("keep", encoding="utf-8")
            repl_res = subprocess.run(["sh", "-c", undo_unpriv], capture_output=True, text=True, check=False)
            self.assertNotEqual(repl_res.returncode, 0, "undo command must refuse replacement directory")
            self.assertTrue((repl / "victim.txt").exists(), "undo command must NOT touch replacement directory")
            (repl / "victim.txt").unlink()
            repl.rmdir()

            # Moving the original stage dir back lets the undo command verify identities and clean up.
            moved_stage.rename(staged_holder["info"]["stage_dir"])
            undo_res = subprocess.run(["sh", "-c", undo_unpriv], capture_output=True, text=True, check=False)
            self.assertEqual(undo_res.returncode, 0, undo_res.stderr)
            self.assertFalse(pathlib.Path(staged_holder["info"]["stage_dir"]).exists())
            self.assertTrue(exp_work.is_dir(), "explicit --work-dir must remain intact")

    # --- P1-2(a): Malformed staging stdout (extra startup notice) cleans up pre-named stage dir ---

    def test_r5_p1_2a_malformed_stage_stdout_cleans_up_or_writes_recovery_note(self) -> None:
        import shlex as _shlex

        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            os.chmod(root, 0o755)
            bin_dir = self._make_bin_dir(root)

            # Subcase 1: non-explicit default work_dir created by staging + extra shell startup notice on stdout.
            default_work = root / "default work"
            args = mod.parse_args(["--ssh-host", "example-node", "--bin-dir", str(bin_dir)])
            args.work_dir = str(default_work)
            args.work_dir_explicit = False
            ssh_calls: list[str] = []
            real_run = subprocess.run

            def fake_run_notice_ok(argv: list[str], *a: Any, **kw: Any) -> subprocess.CompletedProcess[Any]:
                remote_cmd = argv[-1]
                ssh_calls.append(remote_cmd)
                real = real_run(["sh", "-c", remote_cmd], capture_output=True, check=False)
                if len(ssh_calls) == 1:
                    # Remote script succeeded (ok=1, EXIT trap did NOT run), but login shell emitted a banner.
                    self.assertEqual(real.returncode, 0, real.stderr.decode("utf-8", "replace"))
                    return subprocess.CompletedProcess(argv, 0, b"Welcome to Ubuntu 24.04 LTS\n" + real.stdout, real.stderr)
                return subprocess.CompletedProcess(argv, real.returncode, real.stdout, real.stderr)

            with mock.patch.object(subprocess, "run", side_effect=fake_run_notice_ok):
                with self.assertRaisesRegex(mod.VerificationError, "unexpected output of the remote staging script"):
                    mod.run_remote(args)
            self.assertEqual(len(ssh_calls), 2, "caller must run fallback recovery cleanup after malformed staging stdout")
            self.assertFalse(default_work.exists(), "both orphaned stage dir and newly created default parent must be cleaned up")

            # Subcase 2: explicit pre-existing --work-dir + extra startup notice removes stage dir and keeps parent + siblings.
            exp_work = root / "explicit work"
            exp_work.mkdir(mode=0o700)
            (exp_work / "keep.txt").write_text("do-not-delete", encoding="utf-8")
            args2 = mod.parse_args(["--ssh-host", "example-node", "--bin-dir", str(bin_dir), "--work-dir", str(exp_work)])
            ssh_calls2: list[str] = []

            def fake_run_notice_explicit(argv: list[str], *a: Any, **kw: Any) -> subprocess.CompletedProcess[Any]:
                remote_cmd = argv[-1]
                ssh_calls2.append(remote_cmd)
                real = real_run(["sh", "-c", remote_cmd], capture_output=True, check=False)
                if len(ssh_calls2) == 1:
                    self.assertEqual(real.returncode, 0, real.stderr.decode("utf-8", "replace"))
                    return subprocess.CompletedProcess(argv, 0, b"MOTD banner\n" + real.stdout, real.stderr)
                return subprocess.CompletedProcess(argv, real.returncode, real.stdout, real.stderr)

            with mock.patch.object(subprocess, "run", side_effect=fake_run_notice_explicit):
                with self.assertRaisesRegex(mod.VerificationError, "unexpected output of the remote staging script"):
                    mod.run_remote(args2)
            self.assertEqual(len(ssh_calls2), 2)
            self.assertEqual([p.name for p in exp_work.iterdir()], ["keep.txt"])

            # Subcase 3: extra startup notice AND fallback cleanup fails -> writes 0600 recovery note with known path/token/undo.
            fail_work = root / "notice-cleanup-fail"
            fail_work.mkdir(mode=0o700)
            args3 = mod.parse_args(["--ssh-host", "example-node", "--bin-dir", str(bin_dir), "--work-dir", str(fail_work)])
            ssh_calls3: list[str] = []

            def fake_run_notice_cleanup_fail(argv: list[str], *a: Any, **kw: Any) -> subprocess.CompletedProcess[Any]:
                remote_cmd = argv[-1]
                ssh_calls3.append(remote_cmd)
                if len(ssh_calls3) == 1:
                    real = real_run(["sh", "-c", remote_cmd], capture_output=True, check=False)
                    self.assertEqual(real.returncode, 0, real.stderr.decode("utf-8", "replace"))
                    return subprocess.CompletedProcess(argv, 0, b"Banner line\n" + real.stdout, real.stderr)
                return subprocess.CompletedProcess(argv, 255, b"", b"ssh: connect to host example-node: Connection refused\n")

            with mock.patch.object(subprocess, "run", side_effect=fake_run_notice_cleanup_fail):
                with self.assertRaises(mod.VerificationError) as ctx:
                    mod.run_remote(args3)
            note_path = self._extract_note_path(str(ctx.exception))
            try:
                self.assertTrue(note_path.is_file())
                self.assertEqual(stat.S_IMODE(os.lstat(note_path).st_mode), 0o600)
                note_text = note_path.read_text(encoding="utf-8")
            finally:
                note_path.unlink(missing_ok=True)
            orphans = list(fail_work.iterdir())
            self.assertEqual(len(orphans), 1)
            self.assertIn(str(orphans[0]), note_text)
            self.assertIn("stage_token:", note_text)
            undo_lines = [line[len("undo: ") :] for line in note_text.splitlines() if line.startswith("undo: ")]
            self.assertEqual(len(undo_lines), 1, note_text)
            undo_script = _shlex.split(undo_lines[0])[-1]

            # Safety: tampered marker token must cause recovery cleanup to refuse deletion!
            marker = orphans[0] / ".rk-helm-stage-token"
            orig_marker = marker.read_text(encoding="utf-8")
            marker.write_text("0000000000000000 0\n", encoding="utf-8")
            bad_res = subprocess.run(["sh", "-c", undo_script], capture_output=True, text=True, check=False)
            self.assertNotEqual(bad_res.returncode, 0, "recovery cleanup must refuse mismatched marker token")
            self.assertTrue(orphans[0].is_dir(), "mismatched stage dir must NOT be deleted")

            # With original marker restored, undo script removes the orphaned stage dir cleanly.
            marker.write_text(orig_marker, encoding="utf-8")
            ok_res = subprocess.run(["sh", "-c", undo_script], capture_output=True, text=True, check=False)
            self.assertEqual(ok_res.returncode, 0, ok_res.stderr)
            self.assertEqual(list(fail_work.iterdir()), [])

    # --- P1-2(b): SSH drop after stage creation cleans up pre-named stage dir or writes recovery note ---

    def test_r5_p1_2b_ssh_drop_after_stage_creation_cleans_up_or_writes_recovery_note(self) -> None:
        import shlex as _shlex

        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            os.chmod(root, 0o755)
            bin_dir = self._make_bin_dir(root)

            # Subcase 1: SSH drops after remote staging created stage dir + default parent (ok=1) without returning identities.
            drop_work = root / "drop-default-work"
            args = mod.parse_args(["--ssh-host", "example-node", "--bin-dir", str(bin_dir)])
            args.work_dir = str(drop_work)
            args.work_dir_explicit = False
            ssh_calls: list[str] = []
            real_run = subprocess.run

            def fake_run_drop_recover(argv: list[str], *a: Any, **kw: Any) -> subprocess.CompletedProcess[Any]:
                remote_cmd = argv[-1]
                ssh_calls.append(remote_cmd)
                real = real_run(["sh", "-c", remote_cmd], capture_output=True, check=False)
                if len(ssh_calls) == 1:
                    self.assertEqual(real.returncode, 0, real.stderr.decode("utf-8", "replace"))
                    # Connection dropped before client received stdout!
                    return subprocess.CompletedProcess(argv, 255, b"", b"client_loop: send disconnect: Broken pipe\n")
                return subprocess.CompletedProcess(argv, real.returncode, real.stdout, real.stderr)

            with mock.patch.object(subprocess, "run", side_effect=fake_run_drop_recover):
                with self.assertRaisesRegex(mod.VerificationError, r"rc=255"):
                    mod.run_remote(args)
            self.assertEqual(len(ssh_calls), 2, "caller must attempt recovery cleanup after SSH drop")
            self.assertFalse(drop_work.exists(), "both orphaned stage dir and newly created default parent must be cleaned up")

            # Subcase 2: SSH drops during staging AND stays down during recovery cleanup -> recovery note written.
            drop_fail_work = root / "drop-fail-work"
            args2 = mod.parse_args(["--ssh-host", "example-node", "--bin-dir", str(bin_dir)])
            args2.work_dir = str(drop_fail_work)
            args2.work_dir_explicit = False
            ssh_calls2: list[str] = []

            def fake_run_drop_stay_down(argv: list[str], *a: Any, **kw: Any) -> subprocess.CompletedProcess[Any]:
                remote_cmd = argv[-1]
                ssh_calls2.append(remote_cmd)
                if len(ssh_calls2) == 1:
                    real = real_run(["sh", "-c", remote_cmd], capture_output=True, check=False)
                    self.assertEqual(real.returncode, 0, real.stderr.decode("utf-8", "replace"))
                    return subprocess.CompletedProcess(argv, 255, b"", b"client_loop: send disconnect: Broken pipe\n")
                return subprocess.CompletedProcess(argv, 255, b"", b"ssh: Connection timed out\n")

            with mock.patch.object(subprocess, "run", side_effect=fake_run_drop_stay_down):
                with self.assertRaises(mod.VerificationError) as ctx:
                    mod.run_remote(args2)
            note_path = self._extract_note_path(str(ctx.exception))
            try:
                self.assertTrue(note_path.is_file())
                self.assertEqual(stat.S_IMODE(os.lstat(note_path).st_mode), 0o600)
                note_text = note_path.read_text(encoding="utf-8")
            finally:
                note_path.unlink(missing_ok=True)
            orphans = [p for p in drop_fail_work.iterdir() if p.is_dir()]
            self.assertEqual(len(orphans), 1)
            self.assertIn(str(orphans[0]), note_text)
            self.assertIn("stage_token:", note_text)
            undo_lines = [line[len("undo: ") :] for line in note_text.splitlines() if line.startswith("undo: ")]
            self.assertEqual(len(undo_lines), 1, note_text)
            undo_script = _shlex.split(undo_lines[0])[-1]
            ok_res = subprocess.run(["sh", "-c", undo_script], capture_output=True, text=True, check=False)
            self.assertEqual(ok_res.returncode, 0, ok_res.stderr)
            self.assertFalse(drop_fail_work.exists(), "undo command must remove orphaned stage dir and newly created default parent")

            # Subcase 3: pre-existing directory at stage_name fails exclusively without deleting victim,
            # and fallback recovery cleanup refuses to delete it because it lacks the per-run marker token.
            collide_work = root / "collide-work"
            collide_work.mkdir(mode=0o700)
            fixed_name = f"{mod.RUN_DIR_PREFIX}stage-collision123456"
            victim = collide_work / fixed_name
            victim.mkdir(mode=0o700)
            (victim / "important.txt").write_text("must-survive", encoding="utf-8")
            args3 = mod.parse_args(["--ssh-host", "example-node", "--bin-dir", str(bin_dir), "--work-dir", str(collide_work)])

            def fake_run_collide(argv: list[str], *a: Any, **kw: Any) -> subprocess.CompletedProcess[Any]:
                real = real_run(["sh", "-c", argv[-1]], capture_output=True, check=False)
                return subprocess.CompletedProcess(argv, real.returncode, real.stdout, real.stderr)

            with (
                mock.patch.object(mod, "make_stage_name", return_value=fixed_name),
                mock.patch.object(subprocess, "run", side_effect=fake_run_collide),
            ):
                with self.assertRaises(mod.VerificationError) as ctx3:
                    mod.run_remote(args3)
            self.assertTrue((victim / "important.txt").exists(), "pre-existing colliding directory MUST NOT be deleted")
            note3 = self._extract_note_path(str(ctx3.exception))
            note3.unlink(missing_ok=True)


class TestR6ReviewFindings(unittest.TestCase):
    """Fail-before regression tests for the 3 P1 recovery findings from Astra R5 review."""

    def _make_bin_dir(self, root: pathlib.Path) -> pathlib.Path:
        bin_dir = root / "bin"
        bin_dir.mkdir(exist_ok=True)
        for b in mod.cds.REQUIRED_BINS:
            (bin_dir / b).write_text("", encoding="utf-8")
        return bin_dir

    def _extract_note_path(self, text: str) -> pathlib.Path:
        m = re.search(r"recovery note: ([^\s)]+)", text)
        if m is None:
            self.fail(f"expected recovery note path in: {text!r}")
        return pathlib.Path(m.group(1))

    # --- P1-1: Fallback cleanup must NOT report success when stage or parent is missing ---

    def test_r6_p1_1_fallback_missing_stage_or_parent_fails_and_writes_recovery_note(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            os.chmod(root, 0o755)
            bin_dir = self._make_bin_dir(root)
            real_run = subprocess.run

            # Subcase A: stdout banner during staging, stage dir renamed away before fallback runs.
            work_a = root / "missing-stage-work"
            args_a = mod.parse_args(["--ssh-host", "example-node", "--bin-dir", str(bin_dir)])
            args_a.work_dir = str(work_a)
            args_a.work_dir_explicit = False
            calls_a: list[tuple[str, int]] = []
            moved_stage_a = work_a / "renamed-stage-dir"

            def fake_run_a(argv: list[str], *a: Any, **kw: Any) -> subprocess.CompletedProcess[Any]:
                remote_cmd = argv[-1]
                if not calls_a:
                    real = real_run(["sh", "-c", remote_cmd], capture_output=True, check=False)
                    self.assertEqual(real.returncode, 0, real.stderr.decode("utf-8", "replace"))
                    calls_a.append((remote_cmd, real.returncode))
                    # Rename the newly created stage dir before fallback cleanup executes.
                    stages = [p for p in work_a.iterdir() if p.is_dir()]
                    self.assertEqual(len(stages), 1)
                    stages[0].rename(moved_stage_a)
                    return subprocess.CompletedProcess(argv, 0, b"Welcome banner\n" + real.stdout, real.stderr)
                real = real_run(["sh", "-c", remote_cmd], capture_output=True, check=False)
                calls_a.append((remote_cmd, real.returncode))
                return subprocess.CompletedProcess(argv, real.returncode, real.stdout, real.stderr)

            with mock.patch.object(subprocess, "run", side_effect=fake_run_a):
                with self.assertRaises(mod.VerificationError) as ctx_a:
                    mod.run_remote(args_a)

            self.assertEqual(len(calls_a), 2, "fallback recovery cleanup must run after malformed staging stdout")
            self.assertNotEqual(calls_a[1][1], 0, "fallback cleanup MUST fail when stage dir is missing")
            self.assertTrue(moved_stage_a.is_dir(), "renamed stage dir must remain untouched")
            note_a = self._extract_note_path(str(ctx_a.exception))
            try:
                self.assertTrue(note_a.is_file())
                self.assertEqual(stat.S_IMODE(os.lstat(note_a).st_mode), 0o600)
                note_text_a = note_a.read_text(encoding="utf-8")
                self.assertIn("not found during fallback recovery", note_text_a)
            finally:
                note_a.unlink(missing_ok=True)

            # Subcase B: stdout banner during staging, entire parent dir renamed away before fallback runs.
            work_b = root / "missing-parent-work"
            moved_parent_b = root / "renamed-parent-work"
            args_b = mod.parse_args(["--ssh-host", "example-node", "--bin-dir", str(bin_dir)])
            args_b.work_dir = str(work_b)
            args_b.work_dir_explicit = False
            calls_b: list[tuple[str, int]] = []

            def fake_run_b(argv: list[str], *a: Any, **kw: Any) -> subprocess.CompletedProcess[Any]:
                remote_cmd = argv[-1]
                if not calls_b:
                    real = real_run(["sh", "-c", remote_cmd], capture_output=True, check=False)
                    self.assertEqual(real.returncode, 0, real.stderr.decode("utf-8", "replace"))
                    calls_b.append((remote_cmd, real.returncode))
                    work_b.rename(moved_parent_b)
                    return subprocess.CompletedProcess(argv, 0, b"Welcome banner\n" + real.stdout, real.stderr)
                real = real_run(["sh", "-c", remote_cmd], capture_output=True, check=False)
                calls_b.append((remote_cmd, real.returncode))
                return subprocess.CompletedProcess(argv, real.returncode, real.stdout, real.stderr)

            with mock.patch.object(subprocess, "run", side_effect=fake_run_b):
                with self.assertRaises(mod.VerificationError) as ctx_b:
                    mod.run_remote(args_b)

            self.assertEqual(len(calls_b), 2)
            self.assertNotEqual(calls_b[1][1], 0, "fallback cleanup MUST fail when parent dir is missing")
            self.assertTrue(moved_parent_b.is_dir(), "renamed parent dir must remain untouched")
            note_b = self._extract_note_path(str(ctx_b.exception))
            try:
                self.assertTrue(note_b.is_file())
                self.assertEqual(stat.S_IMODE(os.lstat(note_b).st_mode), 0o600)
            finally:
                note_b.unlink(missing_ok=True)

    # --- P1-2: Recorded undo must finish a partially successful cleanup (stage removed, rmdir parent failed) ---

    def test_r6_p1_2_recorded_undo_finishes_partial_cleanup_when_parent_rmdir_fails(self) -> None:
        import shlex as _shlex

        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            os.chmod(root, 0o755)
            bin_dir = self._make_bin_dir(root)
            ssh_cfg = str(root / "ssh_cfg")
            pass_json = json.dumps({"gate": mod.GATE, "mode": mod.MODE_REAL, "status": "PASS", "failures": [], "teardown": {}})
            real_run = subprocess.run

            # Subcase A: normal cleanup removes stage dir, fails rmdir parent due to temporary sibling.
            work_norm = root / "partial-normal-work"
            sibling_norm = work_norm / "temp-sibling"
            args_norm = mod.parse_args(["--ssh-host", "example-node", "--ssh-config", ssh_cfg, "--bin-dir", str(bin_dir)])
            args_norm.work_dir = str(work_norm)
            args_norm.work_dir_explicit = False
            staged_norm: dict[str, Any] = {}

            def fake_run_norm(argv: list[str], *a: Any, **kw: Any) -> subprocess.CompletedProcess[Any]:
                if argv[0] == "scp":
                    return subprocess.CompletedProcess(argv, 0, "", "")
                remote_cmd = argv[-1]
                if "trap cleanup EXIT;" in remote_cmd:
                    real = real_run(["sh", "-c", remote_cmd], capture_output=True, check=False)
                    self.assertEqual(real.returncode, 0, real.stderr.decode("utf-8", "replace"))
                    staged_norm["info"] = mod.parse_stage_output(real.stdout.decode("utf-8"), str(work_norm))
                    return subprocess.CompletedProcess(argv, real.returncode, real.stdout, real.stderr)
                if "tar -xzf" in remote_cmd or "chmod 0700" in remote_cmd:
                    return subprocess.CompletedProcess(argv, 0, b"", b"")
                if "--node-local" in remote_cmd:
                    # Place a temporary sibling inside the run-created parent so rmdir fails.
                    sibling_norm.write_text("hold-parent", encoding="utf-8")
                    return subprocess.CompletedProcess(argv, 0, pass_json, "")
                unpriv = remote_cmd.replace("sudo sh -c ", "sh -c ")
                real = real_run(["sh", "-c", unpriv], capture_output=True, check=False)
                return subprocess.CompletedProcess(argv, real.returncode, real.stdout, real.stderr)

            with mock.patch.object(subprocess, "run", side_effect=fake_run_norm):
                report = mod.run_remote(args_norm)

            self.assertEqual(report["status"], "FAIL", report)
            self.assertFalse(pathlib.Path(staged_norm["info"]["stage_dir"]).exists(), "stage dir must have been removed")
            self.assertTrue(work_norm.is_dir(), "parent dir must still exist while sibling is present")
            rec_norm = report["teardown"]["remote_staging_cleanup"]
            note_norm = pathlib.Path(rec_norm["recovery_note"])
            try:
                self.assertEqual(stat.S_IMODE(os.lstat(note_norm).st_mode), 0o600)
                note_text_norm = note_norm.read_text(encoding="utf-8")
            finally:
                note_norm.unlink(missing_ok=True)
            undo_lines_norm = [ln[len("undo: ") :] for ln in note_text_norm.splitlines() if ln.startswith("undo: ")]
            self.assertEqual(len(undo_lines_norm), 1, note_text_norm)
            undo_argv_norm = _shlex.split(undo_lines_norm[0])
            self.assertEqual(undo_argv_norm[:-1], mod.cds.build_ssh_base_cmd("example-node", ssh_cfg))
            undo_script_norm = undo_argv_norm[-1]

            # Remove sibling and run the recorded parent-only undo command -> must succeed and remove parent!
            sibling_norm.unlink()
            res_norm = real_run(["sh", "-c", undo_script_norm], capture_output=True, text=True, check=False)
            self.assertEqual(res_norm.returncode, 0, f"recorded undo failed: {res_norm.stderr}")
            self.assertFalse(work_norm.exists(), "recorded undo MUST remove the run-created parent directory")

            # Negative check: running parent-only undo when parent is missing must fail.
            res_missing = real_run(["sh", "-c", undo_script_norm], capture_output=True, text=True, check=False)
            self.assertNotEqual(res_missing.returncode, 0, "parent-only undo must fail when parent is missing")

            # Negative check: creating an empty replacement dir at the same path (new dev:ino) must be refused!
            work_norm.mkdir(mode=0o700)
            res_repl_norm = real_run(["sh", "-c", undo_script_norm], capture_output=True, text=True, check=False)
            self.assertNotEqual(res_repl_norm.returncode, 0, "parent-only undo MUST refuse replacement parent")
            self.assertIn("identity changed", res_repl_norm.stderr)
            self.assertTrue(work_norm.is_dir(), "replacement parent directory MUST NOT be removed")
            work_norm.rmdir()

            # Subcase B: fallback cleanup removes stage dir, fails rmdir parent due to temporary sibling.
            work_fb = root / "partial-fallback-work"
            sibling_fb = work_fb / "temp-sibling"
            args_fb = mod.parse_args(["--ssh-host", "example-node", "--ssh-config", ssh_cfg, "--bin-dir", str(bin_dir)])
            args_fb.work_dir = str(work_fb)
            args_fb.work_dir_explicit = False
            calls_fb: list[str] = []
            fb_stage_path: list[pathlib.Path] = []

            def fake_run_fb(argv: list[str], *a: Any, **kw: Any) -> subprocess.CompletedProcess[Any]:
                remote_cmd = argv[-1]
                calls_fb.append(remote_cmd)
                real = real_run(["sh", "-c", remote_cmd], capture_output=True, check=False)
                if len(calls_fb) == 1:
                    self.assertEqual(real.returncode, 0, real.stderr.decode("utf-8", "replace"))
                    stages = [p for p in work_fb.iterdir() if p.is_dir()]
                    self.assertEqual(len(stages), 1)
                    fb_stage_path.append(stages[0])
                    # Place a temporary sibling inside the run-created parent before fallback runs.
                    sibling_fb.write_text("hold-parent", encoding="utf-8")
                    return subprocess.CompletedProcess(argv, 0, b"MOTD banner\n" + real.stdout, real.stderr)
                return subprocess.CompletedProcess(argv, real.returncode, real.stdout, real.stderr)

            with mock.patch.object(subprocess, "run", side_effect=fake_run_fb):
                with self.assertRaises(mod.VerificationError) as ctx_fb:
                    mod.run_remote(args_fb)

            self.assertEqual(len(calls_fb), 2)
            self.assertFalse(fb_stage_path[0].exists(), "fallback cleanup must have removed the verified stage dir")
            self.assertTrue(work_fb.is_dir(), "parent dir must still exist while sibling is present")
            note_fb = self._extract_note_path(str(ctx_fb.exception))
            try:
                self.assertEqual(stat.S_IMODE(os.lstat(note_fb).st_mode), 0o600)
                note_text_fb = note_fb.read_text(encoding="utf-8")
            finally:
                note_fb.unlink(missing_ok=True)
            st_fb = os.lstat(work_fb)
            self.assertIn(f"{st_fb.st_dev}:{st_fb.st_ino}", note_text_fb, "recovery note must record verified parent dev:ino")
            undo_lines_fb = [ln[len("undo: ") :] for ln in note_text_fb.splitlines() if ln.startswith("undo: ")]
            self.assertEqual(len(undo_lines_fb), 1, note_text_fb)
            undo_argv_fb = _shlex.split(undo_lines_fb[0])
            self.assertEqual(undo_argv_fb[:-1], mod.cds.build_ssh_base_cmd("example-node", ssh_cfg))
            undo_script_fb = undo_argv_fb[-1]

            # Remove sibling and run the recorded parent-only undo command -> must succeed and remove parent!
            sibling_fb.unlink()
            res_fb = real_run(["sh", "-c", undo_script_fb], capture_output=True, text=True, check=False)
            self.assertEqual(res_fb.returncode, 0, f"recorded fallback undo failed: {res_fb.stderr}")
            self.assertFalse(work_fb.exists(), "recorded fallback undo MUST remove the run-created parent directory")

            # Negative check: empty replacement parent at the same path (new dev:ino, no STAGE_REMOVED marker) MUST be refused!
            work_fb.mkdir(mode=0o700)
            res_repl_fb = real_run(["sh", "-c", undo_script_fb], capture_output=True, text=True, check=False)
            self.assertNotEqual(res_repl_fb.returncode, 0, "fallback undo MUST refuse replacement parent")
            self.assertIn("not found during fallback recovery", res_repl_fb.stderr)
            self.assertTrue(work_fb.is_dir(), "replacement parent directory MUST NOT be removed")
            work_fb.rmdir()

    # --- P1-3: Fallback must record and verify acquisition-time parent (st_dev, st_ino) in marker ---

    def test_r6_p1_3_fallback_refuses_genuine_stage_moved_into_replacement_parent(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            os.chmod(root, 0o755)
            bin_dir = self._make_bin_dir(root)
            real_run = subprocess.run

            work_dir = root / "moved-into-replacement-parent"
            orig_parent_aside = root / "orig-parent-aside"
            args = mod.parse_args(["--ssh-host", "example-node", "--bin-dir", str(bin_dir)])
            args.work_dir = str(work_dir)
            args.work_dir_explicit = False
            calls: list[tuple[str, int, str]] = []
            stage_name_holder: list[str] = []

            def fake_run(argv: list[str], *a: Any, **kw: Any) -> subprocess.CompletedProcess[Any]:
                remote_cmd = argv[-1]
                if not calls:
                    real = real_run(["sh", "-c", remote_cmd], capture_output=True, check=False)
                    self.assertEqual(real.returncode, 0, real.stderr.decode("utf-8", "replace"))
                    calls.append((remote_cmd, real.returncode, real.stderr.decode("utf-8", "replace")))
                    stages = [p for p in work_dir.iterdir() if p.is_dir()]
                    self.assertEqual(len(stages), 1)
                    sname = stages[0].name
                    stage_name_holder.append(sname)
                    # Move the run-created parent aside, create a fresh replacement parent at work_dir,
                    # and move the genuine marked stage directory into that replacement parent!
                    work_dir.rename(orig_parent_aside)
                    work_dir.mkdir(mode=0o700)
                    (orig_parent_aside / sname).rename(work_dir / sname)
                    return subprocess.CompletedProcess(argv, 0, b"Banner\n" + real.stdout, real.stderr)
                real = real_run(["sh", "-c", remote_cmd], capture_output=True, check=False)
                calls.append((remote_cmd, real.returncode, real.stderr.decode("utf-8", "replace")))
                return subprocess.CompletedProcess(argv, real.returncode, real.stdout, real.stderr)

            with mock.patch.object(subprocess, "run", side_effect=fake_run):
                with self.assertRaises(mod.VerificationError) as ctx:
                    mod.run_remote(args)

            self.assertEqual(len(calls), 2)
            self.assertNotEqual(calls[1][1], 0, "fallback MUST refuse when live parent dev:ino != marker parent dev:ino")
            self.assertTrue(work_dir.is_dir(), "replacement parent directory MUST NOT be removed!")
            self.assertTrue((work_dir / stage_name_holder[0]).is_dir(), "stage inside replacement parent MUST NOT be touched")
            note = self._extract_note_path(str(ctx.exception))
            try:
                self.assertTrue(note.is_file())
                self.assertEqual(stat.S_IMODE(os.lstat(note).st_mode), 0o600)
            finally:
                note.unlink(missing_ok=True)

            # Also verify malformed parent_id values in the stage marker are strictly rejected.
            bad_work = root / "bad-marker-work"
            bad_work.mkdir(mode=0o700)
            tok = mod.make_stage_token()
            sname = mod.make_stage_name()
            st_proc = real_run(
                ["sh", "-c", mod.remote_stage_script(str(bad_work), stage_name=sname, stage_token=tok)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(st_proc.returncode, 0, st_proc.stderr)
            stage_p = bad_work / sname
            marker = stage_p / mod.STAGE_MARKER_NAME
            rec_script = mod.remote_stage_recovery_cleanup_script(str(stage_p), str(bad_work), tok, allow_remove_parent=True)
            for bad_content in (
                f"{tok} 1\n",
                f"{tok} 1 bad:id\n",
                f"{tok} 1 10:\n",
                f"{tok} 1 :20\n",
                f"{tok} 1 10:20:30\n",
                f"{tok} 1 10:20 extra\n",
            ):
                marker.write_text(bad_content, encoding="utf-8")
                res = real_run(["sh", "-c", rec_script], capture_output=True, text=True, check=False)
                self.assertNotEqual(res.returncode, 0, f"malformed marker {bad_content!r} must be rejected")
                self.assertTrue(stage_p.is_dir(), f"stage dir must not be deleted for {bad_content!r}")
                self.assertTrue(bad_work.is_dir(), f"parent dir must not be deleted for {bad_content!r}")


class TestR7ReviewFindings(unittest.TestCase):
    """Fail-before regression tests for the 3 P1 findings from Astra R6 review."""

    def _make_bin_dir(self, root: pathlib.Path) -> pathlib.Path:
        bin_dir = root / "bin"
        bin_dir.mkdir(exist_ok=True)
        for b in mod.cds.REQUIRED_BINS:
            (bin_dir / b).write_text("", encoding="utf-8")
        return bin_dir

    def _extract_note_path(self, text: str) -> pathlib.Path:
        m = re.search(r"recovery note: ([^\s)]+)", text)
        if m is None:
            self.fail(f"expected recovery note path in: {text!r}")
        return pathlib.Path(m.group(1))

    def _make_inode_reuse_stat_env(
        self,
        root: pathlib.Path,
        target_path: pathlib.Path,
        spoofed_dev_ino: str,
        name: str = "reuse-bin",
    ) -> dict[str, str]:
        """Return an env whose `stat` shim delegates to real `stat` except
        returning `spoofed_dev_ino` for `stat -c %d:%i -- <target_path>`,
        deterministically simulating kernel dev:ino reuse on an unrelated
        replacement directory."""
        import shlex as _shlex
        import shutil as _shutil

        real_stat = _shutil.which("stat")
        self.assertIsNotNone(real_stat, "real `stat` binary required")
        fake_bin = root / name
        fake_bin.mkdir(mode=0o755, exist_ok=True)
        shim = fake_bin / "stat"
        shim.write_text(
            "#!/bin/sh\n"
            f'if [ "$1" = "-c" ] && [ "$2" = "%d:%i" ] && [ "$3" = "--" ] && [ "$4" = {_shlex.quote(str(target_path))} ]; then\n'
            f'  printf "%s\\n" {_shlex.quote(spoofed_dev_ino)}\n'
            "  exit 0\n"
            "fi\n"
            f'exec {_shlex.quote(str(real_stat))} "$@"\n',
            encoding="utf-8",
        )
        os.chmod(shim, 0o755)
        return {**os.environ, "PATH": f"{fake_bin}:{os.environ.get('PATH', '')}"}

    # --- P1-1: Parent removal undo MUST be inode-reuse-proof (requires .rk-helm-parent-$tok STAGE_REMOVED) ---

    def test_r7_p1_1_undo_refuses_replacement_parent_even_with_exact_reused_inode(self) -> None:
        import shlex as _shlex

        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            os.chmod(root, 0o755)
            bin_dir = self._make_bin_dir(root)
            ssh_cfg = str(root / "ssh_cfg")
            pass_json = json.dumps({"gate": mod.GATE, "mode": mod.MODE_REAL, "status": "PASS", "failures": [], "teardown": {}})
            real_run = subprocess.run

            # Subcase A: normal cleanup removes stage, fails rmdir parent due to sibling -> undo recorded.
            # After undo removes original parent (or original parent is replaced by an unrelated empty dir
            # that reuses the EXACT SAME dev:ino!), undo MUST fail rc!=0 and leave the replacement intact!
            work_norm = root / "reuse-normal-work"
            sibling_norm = work_norm / "temp-sibling"
            args_norm = mod.parse_args(["--ssh-host", "example-node", "--ssh-config", ssh_cfg, "--bin-dir", str(bin_dir)])
            args_norm.work_dir = str(work_norm)
            args_norm.work_dir_explicit = False
            staged_norm: dict[str, Any] = {}

            def fake_run_norm(argv: list[str], *a: Any, **kw: Any) -> subprocess.CompletedProcess[Any]:
                if argv[0] == "scp":
                    return subprocess.CompletedProcess(argv, 0, "", "")
                remote_cmd = argv[-1]
                if "trap cleanup EXIT;" in remote_cmd:
                    real = real_run(["sh", "-c", remote_cmd], capture_output=True, check=False)
                    self.assertEqual(real.returncode, 0, real.stderr.decode("utf-8", "replace"))
                    staged_norm["info"] = mod.parse_stage_output(real.stdout.decode("utf-8"), str(work_norm))
                    return subprocess.CompletedProcess(argv, real.returncode, real.stdout, real.stderr)
                if "tar -xzf" in remote_cmd or "chmod 0700" in remote_cmd:
                    return subprocess.CompletedProcess(argv, 0, b"", b"")
                if "--node-local" in remote_cmd:
                    sibling_norm.write_text("hold-parent", encoding="utf-8")
                    return subprocess.CompletedProcess(argv, 0, pass_json, "")
                unpriv = remote_cmd.replace("sudo sh -c ", "sh -c ")
                real = real_run(["sh", "-c", unpriv], capture_output=True, check=False)
                return subprocess.CompletedProcess(argv, real.returncode, real.stdout, real.stderr)

            with mock.patch.object(subprocess, "run", side_effect=fake_run_norm):
                report = mod.run_remote(args_norm)

            self.assertEqual(report["status"], "FAIL", report)
            orig_pid_norm = staged_norm["info"]["parent_id"]
            rec_norm = report["teardown"]["remote_staging_cleanup"]
            note_norm = pathlib.Path(rec_norm["recovery_note"])
            try:
                note_text_norm = note_norm.read_text(encoding="utf-8")
            finally:
                note_norm.unlink(missing_ok=True)
            undo_lines_norm = [ln[len("undo: ") :] for ln in note_text_norm.splitlines() if ln.startswith("undo: ")]
            self.assertEqual(len(undo_lines_norm), 1, note_text_norm)
            undo_script_norm = _shlex.split(undo_lines_norm[0])[-1]

            # Remove sibling and finish undo cleanly first.
            sibling_norm.unlink()
            res_ok = real_run(["sh", "-c", undo_script_norm], capture_output=True, text=True, check=False)
            self.assertEqual(res_ok.returncode, 0, res_ok.stderr)
            self.assertFalse(work_norm.exists())

            # Now simulate an unrelated empty replacement dir at work_norm reusing the EXACT SAME dev:ino!
            work_norm.mkdir(mode=0o700)
            reuse_env_norm = self._make_inode_reuse_stat_env(root, work_norm, orig_pid_norm, name="reuse-norm-bin")
            res_reuse_norm = real_run(
                ["sh", "-c", undo_script_norm],
                capture_output=True,
                text=True,
                env=reuse_env_norm,
                check=False,
            )
            self.assertNotEqual(
                res_reuse_norm.returncode,
                0,
                "normal undo MUST refuse replacement empty parent even with identical reused dev:ino",
            )
            self.assertTrue(
                work_norm.is_dir(),
                "unrelated replacement directory with reused dev:ino MUST NOT be removed",
            )
            work_norm.rmdir()

            # Subcase B: fallback cleanup removes stage, fails rmdir parent due to sibling -> undo recorded.
            # Simulate unrelated empty replacement dir reusing the EXACT SAME dev:ino -> MUST be refused!
            work_fb = root / "reuse-fallback-work"
            sibling_fb = work_fb / "temp-sibling"
            args_fb = mod.parse_args(["--ssh-host", "example-node", "--ssh-config", ssh_cfg, "--bin-dir", str(bin_dir)])
            args_fb.work_dir = str(work_fb)
            args_fb.work_dir_explicit = False
            calls_fb: list[str] = []
            orig_pid_fb_holder: list[str] = []

            def fake_run_fb(argv: list[str], *a: Any, **kw: Any) -> subprocess.CompletedProcess[Any]:
                remote_cmd = argv[-1]
                calls_fb.append(remote_cmd)
                real = real_run(["sh", "-c", remote_cmd], capture_output=True, check=False)
                if len(calls_fb) == 1:
                    self.assertEqual(real.returncode, 0, real.stderr.decode("utf-8", "replace"))
                    st = os.lstat(work_fb)
                    orig_pid_fb_holder.append(f"{st.st_dev}:{st.st_ino}")
                    sibling_fb.write_text("hold-parent", encoding="utf-8")
                    return subprocess.CompletedProcess(argv, 0, b"Banner\n" + real.stdout, real.stderr)
                return subprocess.CompletedProcess(argv, real.returncode, real.stdout, real.stderr)

            with mock.patch.object(subprocess, "run", side_effect=fake_run_fb):
                with self.assertRaises(mod.VerificationError) as ctx_fb:
                    mod.run_remote(args_fb)

            note_fb = self._extract_note_path(str(ctx_fb.exception))
            try:
                note_text_fb = note_fb.read_text(encoding="utf-8")
            finally:
                note_fb.unlink(missing_ok=True)
            undo_lines_fb = [ln[len("undo: ") :] for ln in note_text_fb.splitlines() if ln.startswith("undo: ")]
            self.assertEqual(len(undo_lines_fb), 1, note_text_fb)
            undo_script_fb = _shlex.split(undo_lines_fb[0])[-1]

            sibling_fb.unlink()
            res_fb_ok = real_run(["sh", "-c", undo_script_fb], capture_output=True, text=True, check=False)
            self.assertEqual(res_fb_ok.returncode, 0, res_fb_ok.stderr)
            self.assertFalse(work_fb.exists())

            work_fb.mkdir(mode=0o700)
            reuse_env_fb = self._make_inode_reuse_stat_env(root, work_fb, orig_pid_fb_holder[0], name="reuse-fb-bin")
            res_reuse_fb = real_run(
                ["sh", "-c", undo_script_fb],
                capture_output=True,
                text=True,
                env=reuse_env_fb,
                check=False,
            )
            self.assertNotEqual(
                res_reuse_fb.returncode,
                0,
                "fallback undo MUST refuse replacement empty parent even with identical reused dev:ino",
            )
            self.assertTrue(
                work_fb.is_dir(),
                "unrelated replacement directory with reused dev:ino MUST NOT be removed by fallback undo",
            )
            work_fb.rmdir()

    # --- P1-2: Lost SSH stdout after partial cleanup must still allow recorded undo to finish cleanly ---

    def test_r7_p1_2_lost_ssh_stdout_after_partial_cleanup_resumes_and_blocks_renamed_stage(self) -> None:
        import shlex as _shlex

        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            os.chmod(root, 0o755)
            bin_dir = self._make_bin_dir(root)
            ssh_cfg = str(root / "ssh_cfg")
            pass_json = json.dumps({"gate": mod.GATE, "mode": mod.MODE_REAL, "status": "PASS", "failures": [], "teardown": {}})
            real_run = subprocess.run

            # Subcase A: Normal cleanup removes stage, fails rmdir due to sibling, AND SSH drops (rc=255, stdout="").
            work_norm = root / "drop-partial-normal"
            sibling_norm = work_norm / "temp-sibling"
            args_norm = mod.parse_args(["--ssh-host", "example-node", "--ssh-config", ssh_cfg, "--bin-dir", str(bin_dir)])
            args_norm.work_dir = str(work_norm)
            args_norm.work_dir_explicit = False
            staged_norm: dict[str, Any] = {}

            def fake_run_norm(argv: list[str], *a: Any, **kw: Any) -> subprocess.CompletedProcess[Any]:
                if argv[0] == "scp":
                    return subprocess.CompletedProcess(argv, 0, "", "")
                remote_cmd = argv[-1]
                if "trap cleanup EXIT;" in remote_cmd:
                    real = real_run(["sh", "-c", remote_cmd], capture_output=True, check=False)
                    self.assertEqual(real.returncode, 0, real.stderr.decode("utf-8", "replace"))
                    staged_norm["info"] = mod.parse_stage_output(real.stdout.decode("utf-8"), str(work_norm))
                    return subprocess.CompletedProcess(argv, real.returncode, real.stdout, real.stderr)
                if "tar -xzf" in remote_cmd or "chmod 0700" in remote_cmd:
                    return subprocess.CompletedProcess(argv, 0, b"", b"")
                if "--node-local" in remote_cmd:
                    sibling_norm.write_text("hold", encoding="utf-8")
                    return subprocess.CompletedProcess(argv, 0, pass_json, "")
                # Run real cleanup on host (removes stage, fails parent removal due to sibling),
                # then simulate SSH disconnect dropping all stdout!
                unpriv = remote_cmd.replace("sudo sh -c ", "sh -c ")
                real = real_run(["sh", "-c", unpriv], capture_output=True, check=False)
                self.assertNotEqual(real.returncode, 0)
                return subprocess.CompletedProcess(argv, 255, b"", b"client_loop: send disconnect: Broken pipe\n")

            with mock.patch.object(subprocess, "run", side_effect=fake_run_norm):
                report = mod.run_remote(args_norm)

            self.assertEqual(report["status"], "FAIL", report)
            self.assertFalse(pathlib.Path(staged_norm["info"]["stage_dir"]).exists(), "stage dir was removed on-host")
            self.assertTrue(work_norm.is_dir(), "parent dir remains while sibling exists")
            note_norm = pathlib.Path(report["teardown"]["remote_staging_cleanup"]["recovery_note"])
            try:
                self.assertEqual(stat.S_IMODE(os.lstat(note_norm).st_mode), 0o600)
                note_text_norm = note_norm.read_text(encoding="utf-8")
            finally:
                note_norm.unlink(missing_ok=True)
            undo_lines_norm = [ln[len("undo: ") :] for ln in note_text_norm.splitlines() if ln.startswith("undo: ")]
            self.assertEqual(len(undo_lines_norm), 1, note_text_norm)
            undo_script_norm = _shlex.split(undo_lines_norm[0])[-1].replace("sudo sh -c ", "sh -c ")

            # Clear sibling and run recorded undo -> MUST succeed via on-host STAGE_REMOVED proof and remove parent!
            sibling_norm.unlink()
            res_norm = real_run(["sh", "-c", undo_script_norm], capture_output=True, text=True, check=False)
            self.assertEqual(res_norm.returncode, 0, f"undo after lost SSH stdout failed: {res_norm.stderr}")
            self.assertFalse(work_norm.exists(), "parent dir must be cleanly removed after sibling is cleared")

            # Subcase B: Fallback cleanup removes stage, fails rmdir due to sibling, AND SSH drops (rc=255, stdout="").
            work_fb = root / "drop-partial-fallback"
            sibling_fb = work_fb / "temp-sibling"
            args_fb = mod.parse_args(["--ssh-host", "example-node", "--ssh-config", ssh_cfg, "--bin-dir", str(bin_dir)])
            args_fb.work_dir = str(work_fb)
            args_fb.work_dir_explicit = False
            calls_fb: list[str] = []
            fb_stage: list[pathlib.Path] = []

            def fake_run_fb(argv: list[str], *a: Any, **kw: Any) -> subprocess.CompletedProcess[Any]:
                remote_cmd = argv[-1]
                calls_fb.append(remote_cmd)
                real = real_run(["sh", "-c", remote_cmd], capture_output=True, check=False)
                if len(calls_fb) == 1:
                    self.assertEqual(real.returncode, 0, real.stderr.decode("utf-8", "replace"))
                    stages = [p for p in work_fb.iterdir() if p.is_dir()]
                    self.assertEqual(len(stages), 1)
                    fb_stage.append(stages[0])
                    sibling_fb.write_text("hold", encoding="utf-8")
                    return subprocess.CompletedProcess(argv, 255, b"", b"client_loop: send disconnect: Broken pipe\n")
                # Fallback ran on host (removed stage, left parent due to sibling), then SSH dropped with empty stdout!
                self.assertNotEqual(real.returncode, 0)
                return subprocess.CompletedProcess(argv, 255, b"", b"client_loop: send disconnect: Broken pipe\n")

            with mock.patch.object(subprocess, "run", side_effect=fake_run_fb):
                with self.assertRaises(mod.VerificationError) as ctx_fb:
                    mod.run_remote(args_fb)

            self.assertEqual(len(calls_fb), 2)
            self.assertFalse(fb_stage[0].exists(), "fallback removed stage dir on-host")
            self.assertTrue(work_fb.is_dir(), "parent dir remains while sibling exists")
            note_fb = self._extract_note_path(str(ctx_fb.exception))
            try:
                self.assertEqual(stat.S_IMODE(os.lstat(note_fb).st_mode), 0o600)
                note_text_fb = note_fb.read_text(encoding="utf-8")
            finally:
                note_fb.unlink(missing_ok=True)
            undo_lines_fb = [ln[len("undo: ") :] for ln in note_text_fb.splitlines() if ln.startswith("undo: ")]
            self.assertEqual(len(undo_lines_fb), 1, note_text_fb)
            undo_script_fb = _shlex.split(undo_lines_fb[0])[-1]

            sibling_fb.unlink()
            res_fb = real_run(["sh", "-c", undo_script_fb], capture_output=True, text=True, check=False)
            self.assertEqual(res_fb.returncode, 0, f"fallback undo after lost SSH stdout failed: {res_fb.stderr}")
            self.assertFalse(work_fb.exists(), "parent dir must be cleanly removed by fallback undo")

            # Subcase C: If stage dir was renamed away (parent marker still STAGED, NOT STAGE_REMOVED),
            # undo MUST still fail rc!=0 and leave both parent and renamed stage intact!
            work_ren = root / "renamed-stage-still-staged"
            moved_ren = root / "moved-stage-outside"
            args_ren = mod.parse_args(["--ssh-host", "example-node", "--ssh-config", ssh_cfg, "--bin-dir", str(bin_dir)])
            args_ren.work_dir = str(work_ren)
            args_ren.work_dir_explicit = False
            staged_ren: dict[str, Any] = {}

            def fake_run_ren(argv: list[str], *a: Any, **kw: Any) -> subprocess.CompletedProcess[Any]:
                if argv[0] == "scp":
                    return subprocess.CompletedProcess(argv, 0, "", "")
                remote_cmd = argv[-1]
                if "trap cleanup EXIT;" in remote_cmd:
                    real = real_run(["sh", "-c", remote_cmd], capture_output=True, check=False)
                    self.assertEqual(real.returncode, 0, real.stderr.decode("utf-8", "replace"))
                    staged_ren["info"] = mod.parse_stage_output(real.stdout.decode("utf-8"), str(work_ren))
                    return subprocess.CompletedProcess(argv, real.returncode, real.stdout, real.stderr)
                if "tar -xzf" in remote_cmd or "chmod 0700" in remote_cmd:
                    return subprocess.CompletedProcess(argv, 0, b"", b"")
                if "--node-local" in remote_cmd:
                    pathlib.Path(staged_ren["info"]["stage_dir"]).rename(moved_ren)
                    return subprocess.CompletedProcess(argv, 0, pass_json, "")
                unpriv = remote_cmd.replace("sudo sh -c ", "sh -c ")
                real = real_run(["sh", "-c", unpriv], capture_output=True, check=False)
                return subprocess.CompletedProcess(argv, real.returncode, real.stdout, real.stderr)

            with mock.patch.object(subprocess, "run", side_effect=fake_run_ren):
                report_ren = mod.run_remote(args_ren)

            self.assertEqual(report_ren["status"], "FAIL", report_ren)
            note_ren = pathlib.Path(report_ren["teardown"]["remote_staging_cleanup"]["recovery_note"])
            try:
                note_text_ren = note_ren.read_text(encoding="utf-8")
            finally:
                note_ren.unlink(missing_ok=True)
            undo_lines_ren = [ln[len("undo: ") :] for ln in note_text_ren.splitlines() if ln.startswith("undo: ")]
            undo_script_ren = _shlex.split(undo_lines_ren[0])[-1].replace("sudo sh -c ", "sh -c ")
            res_ren = real_run(["sh", "-c", undo_script_ren], capture_output=True, text=True, check=False)
            self.assertNotEqual(res_ren.returncode, 0, "undo MUST fail when stage was renamed away (STAGED, not STAGE_REMOVED)")
            self.assertTrue(work_ren.is_dir(), "parent dir must not be removed when stage was renamed away")
            self.assertTrue(moved_ren.is_dir(), "renamed stage dir must remain untouched")

    # --- P1-3: Staging must NEVER overwrite acquisition-time orig_pid if parent is replaced mid-staging ---

    def test_r7_p1_3_staging_fails_when_parent_replaced_after_mkdir_and_never_overwrites_orig_pid(self) -> None:
        import shlex as _shlex
        import shutil as _shutil

        real_stat = _shutil.which("stat")
        self.assertIsNotNone(real_stat, "real `stat` binary required")

        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            os.chmod(root, 0o755)

            for preexist in (False, True):
                work_dir = root / f"race-parent-{int(preexist)}"
                aside_dir = root / f"race-aside-{int(preexist)}"
                if preexist:
                    work_dir.mkdir(mode=0o700)

                flag_file = root / f"swapped-{int(preexist)}"
                fake_bin = root / f"race-bin-{int(preexist)}"
                fake_bin.mkdir(mode=0o755)
                shim = fake_bin / "stat"
                # On the first `stat -c %u -- "$p"` (which happens AFTER `mkdir` / initial `orig_pid` capture),
                # swap `work_dir` with a brand-new replacement directory containing `victim.txt`.
                shim.write_text(
                    "#!/bin/sh\n"
                    f'if [ "$1" = "-c" ] && [ "$2" = "%u" ] && [ "$3" = "--" ] && [ "$4" = {_shlex.quote(str(work_dir))} ] && [ ! -e {_shlex.quote(str(flag_file))} ]; then\n'
                    f'  : > {_shlex.quote(str(flag_file))}\n'
                    f'  mv -- {_shlex.quote(str(work_dir))} {_shlex.quote(str(aside_dir))}\n'
                    f'  mkdir -m 0700 -- {_shlex.quote(str(work_dir))}\n'
                    f'  printf "victim\\n" > {_shlex.quote(str(work_dir / "victim.txt"))}\n'
                    "fi\n"
                    f'exec {_shlex.quote(str(real_stat))} "$@"\n',
                    encoding="utf-8",
                )
                os.chmod(shim, 0o755)
                env = {**os.environ, "PATH": f"{fake_bin}:{os.environ.get('PATH', '')}"}

                tok = mod.make_stage_token()
                sname = mod.make_stage_name()
                script = mod.remote_stage_script(str(work_dir), stage_name=sname, stage_token=tok)
                proc = subprocess.run(["sh", "-c", script], capture_output=True, text=True, env=env, check=False)

                self.assertTrue(flag_file.exists(), "test shim must have triggered parent replacement")
                self.assertNotEqual(
                    proc.returncode,
                    0,
                    f"staging MUST fail when parent is replaced mid-staging (preexist={preexist}); stdout={proc.stdout!r}",
                )
                self.assertEqual(proc.stdout.strip(), "", "failed staging must emit no stdout metadata")
                self.assertTrue((work_dir / "victim.txt").is_file(), "replacement parent and its contents MUST NOT be touched")
                self.assertFalse((work_dir / sname).exists(), "no stage dir may be created inside replacement parent")


if __name__ == "__main__":
    unittest.main()
