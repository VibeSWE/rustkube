#!/usr/bin/env python3
"""Served-surface gate against the RELEASE `rustkube-server-single` binary.

Rule 1 of the definition of done: a build-graph node is `done` only when what
it built is reachable through the shipped server. This gate starts the release
binary as an operator would (`server --single-node`, durable storage,
production controller defaults), and with the real pinned `kubectl` v1.37:

1. reads legacy discovery and applies `surface.compare` against
   `surface.json` (the same rules as the tier-1 test
   `crates/rustkube-server-single/tests/suite/served_surface.rs`);
2. proves each served group with real requests:
   - `core-legacy`: `v1/componentstatuses` (list, get, short name `cs`,
     v1.19+ deprecation `Warning` header, read-only enforcement) and legacy
     `POST /api/v1/namespaces/{ns}/bindings`;
   - `batch`: Job defaulting, controller Pod creation and completion, matching
     AND non-matching `status.successful` field selectors, `/status` spec
     isolation, immutable template rejection, and GC cleanup;
   - `storage.k8s.io`: client requests for all 6 advertised kinds
     (`StorageClass`, `VolumeAttachment`, `CSIDriver`, `CSINode`,
     `CSIStorageCapacity`, `VolumeAttributesClass`) and both status endpoints
     (`volumeattachments/status`, `csinodes/status`);
   - `node.k8s.io`: `RuntimeClass` round-trip and validation;
   - `apiextensions.k8s.io`: CRD establishment, CR round-trip & schema check,
     namespace deletion with a live CR and `CSIStorageCapacity` (namespace
     reuse exposes neither), GC deletion of a CR dependent, and a DURABLE
     restart with a live CRD + CR still present;
   - `scheduling.k8s.io`: system `PriorityClass` bootstrap, delete protection,
     and Pod priority admission;
   - `storagemigration.k8s.io`: a `StorageVersionMigration` of a served
     resource reaches `Succeeded=True` with `status.resourceVersion` stamped by
     the in-process storage version migrator, one of an unknown resource
     reaches `Failed=True`, and `spec.resource` is immutable;
   - `worker-a-checks`: client checks for Worker A's R2 findings (default
     StorageClass on a PVC, RuntimeClass applied to a Pod, strategy `Warning:`
     header, and empty `inlineVolumeSpec` rejection on `VolumeAttachment`).

The sandbox this gate runs in cannot start containers (no root, no user
namespaces), so the server runs with `--fake-runtime`: the Job's pod is
created, scheduled and reported Running by the real scheduler + kubelet over
the fake runtime, and the gate then plays the container's part by writing
`status.phase: Succeeded` through `pods/status`. Everything else (API,
admission, controllers, durable WAL/RaftStore, garbage collection) is the
shipped code.

Writes a JSON report (`--report`); exit status 0 only when every check passed.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[1]
sys.path.insert(0, str(HERE))
import surface  # noqa: E402

sys.path.insert(0, str(REPO_ROOT / "tools" / "kubectl-skew-harness"))
from skewharness import install  # noqa: E402


class Failure(Exception):
    pass


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Kubectl:
    def __init__(self, binary: Path, kubeconfig: Path, cache: Path, log: list):
        self.binary, self.kubeconfig, self.cache, self.log = binary, kubeconfig, cache, log

    def run(self, *args: str, stdin: str | None = None, timeout: int = 60) -> subprocess.CompletedProcess:
        cmd = [str(self.binary), f"--kubeconfig={self.kubeconfig}", f"--cache-dir={self.cache}", *args]
        r = subprocess.run(cmd, input=stdin, capture_output=True, text=True, timeout=timeout)
        self.log.append(
            {
                "kubectl": " ".join(args),
                "exit": r.returncode,
                "stdout": r.stdout[-2000:],
                "stderr": r.stderr[-1000:],
            }
        )
        return r

    def ok(self, *args: str, stdin: str | None = None, timeout: int = 60) -> str:
        r = self.run(*args, stdin=stdin, timeout=timeout)
        if r.returncode != 0:
            raise Failure(f"kubectl {' '.join(args)}: exit {r.returncode}: {r.stderr.strip() or r.stdout.strip()}")
        return r.stdout

    def ok_with_stderr(self, *args: str, stdin: str | None = None, timeout: int = 60) -> tuple[str, str]:
        r = self.run(*args, stdin=stdin, timeout=timeout)
        if r.returncode != 0:
            raise Failure(f"kubectl {' '.join(args)}: exit {r.returncode}: {r.stderr.strip() or r.stdout.strip()}")
        return r.stdout, r.stderr

    def fails(self, *args: str, needle: str | None = None, stdin: str | None = None) -> str:
        r = self.run(*args, stdin=stdin)
        out = r.stderr + r.stdout
        if r.returncode == 0 or (needle is not None and needle not in out):
            raise Failure(
                f"kubectl {' '.join(args)}: expected failure"
                + (f" containing {needle!r}" if needle is not None else "")
                + f", got exit {r.returncode}: {out.strip()}"
            )
        return out.strip()

    def json(self, *args: str) -> dict:
        return json.loads(self.ok(*args, "-o", "json"))

    def raw(self, path: str) -> dict:
        return json.loads(self.ok("get", "--raw", path))

    def api_post(self, path: str, body: dict) -> tuple[int, dict, list[str]]:
        """POST JSON directly to the API server to inspect structured Status JSON and headers."""
        server_url = None
        for line in self.kubeconfig.read_text().splitlines():
            stripped = line.strip()
            if stripped.startswith("server:"):
                server_url = stripped.split(":", 1)[1].strip().strip("'\"")
                break
        if not server_url:
            raise Failure(f"could not find server URL in {self.kubeconfig}")
        pki_dir = self.kubeconfig.parent / "pki"
        ctx = ssl.create_default_context(cafile=str(pki_dir / "ca.crt"))
        ctx.load_cert_chain(certfile=str(pki_dir / "admin.crt"), keyfile=str(pki_dir / "admin.key"))
        req = urllib.request.Request(
            f"{server_url.rstrip('/')}{path}",
            data=json.dumps(body).encode("utf-8"),
            headers={"Content-Type": "application/json", "Accept": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, context=ctx, timeout=30) as resp:
                warnings = resp.headers.get_all("Warning") or []
                return resp.status, json.loads(resp.read().decode("utf-8")), warnings
        except urllib.error.HTTPError as exc:
            warnings = exc.headers.get_all("Warning") or []
            raw = exc.read().decode("utf-8")
            try:
                parsed = json.loads(raw)
            except json.JSONDecodeError:
                parsed = {"raw": raw}
            return exc.code, parsed, warnings


def expect(cond: bool, msg: str) -> None:
    if not cond:
        raise Failure(msg)


def wait_for(what: str, probe, timeout: float = 60.0, interval: float = 0.2):
    deadline = time.monotonic() + timeout
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if last:
            return last
        time.sleep(interval)
    raise Failure(f"timed out after {timeout:.0f}s waiting for {what} (last: {last!r})")


def discover(k: Kubectl) -> dict:
    version = k.raw("/version")["gitVersion"]
    core = k.raw("/api")["versions"]
    docs = {v: k.raw(f"/api/{v}") for v in core}
    groups = []
    for g in k.raw("/apis")["groups"]:
        versions = [v["version"] for v in g["versions"]]
        groups.append({"name": g["name"], "versions": versions, "preferredVersion": g["preferredVersion"]["version"]})
        for v in versions:
            docs[f"{g['name']}/{v}"] = k.raw(f"/apis/{g['name']}/{v}")
    return surface.normalize_discovery(version, core, groups, docs)


def api_resources(k: Kubectl, group: str) -> set[str]:
    out = k.ok("api-resources", f"--api-group={group}", "-o", "name", "--no-headers")
    return {line.strip() for line in out.splitlines() if line.strip()}


# --- per-group proofs ---------------------------------------------------------


def prove_core_legacy(k: Kubectl) -> dict:
    core_res = api_resources(k, "")
    expect("componentstatuses" in core_res, f"componentstatuses missing from core api-resources: {sorted(core_res)}")
    expect("bindings" in core_res, f"bindings missing from core api-resources: {sorted(core_res)}")

    # `v1/componentstatuses`: list + short name `cs` + deprecation warning + named get + read-only.
    out, err = k.ok_with_stderr("get", "cs", "--no-headers")
    expect(
        "v1 ComponentStatus is deprecated in v1.19+" in err,
        f"expected deprecation Warning on `kubectl get cs`, stderr was: {err!r}",
    )
    rows = {line.split()[0]: line.split()[1] for line in out.splitlines() if line.strip()}
    expect(
        rows == {"controller-manager": "Healthy", "etcd-0": "Healthy", "scheduler": "Healthy"},
        f"unexpected `kubectl get cs` rows: {rows}",
    )
    etcd = k.json("get", "componentstatus", "etcd-0")
    expect(
        etcd["kind"] == "ComponentStatus"
        and etcd["metadata"]["name"] == "etcd-0"
        and etcd["conditions"][0]["status"] == "True",
        f"unexpected componentstatus etcd-0: {etcd}",
    )
    k.fails("delete", "cs", "etcd-0", needle="MethodNotAllowed")

    # Legacy `POST /api/v1/namespaces/default/bindings`: bind a pod whose
    # schedulerName is not the default scheduler so it stays Pending until we bind it.
    nodes = k.json("get", "nodes")["items"]
    expect(bool(nodes), "expected at least one Node for legacy binding proof")
    node_name = nodes[0]["metadata"]["name"]
    pod_yaml = """\
apiVersion: v1
kind: Pod
metadata:
  name: surface-legacy-bind
  namespace: default
spec:
  schedulerName: manual-surface-scheduler
  containers:
  - name: c
    image: registry.invalid/surface/pause:1
"""
    k.ok("create", "-f", "-", stdin=pod_yaml)
    try:
        before = k.json("get", "pod", "surface-legacy-bind", "-n", "default")
        expect(not before["spec"].get("nodeName"), f"pod already bound before legacy binding: {before['spec']}")
        binding = {
            "apiVersion": "v1",
            "kind": "Binding",
            "metadata": {"name": "surface-legacy-bind", "namespace": "default"},
            "target": {"apiVersion": "v1", "kind": "Node", "name": node_name},
        }
        resp = json.loads(k.ok("create", "--raw", "/api/v1/namespaces/default/bindings", "-f", "-", stdin=json.dumps(binding)))
        expect(resp.get("status") == "Success", f"legacy binding reply: {resp}")
        after = k.json("get", "pod", "surface-legacy-bind", "-n", "default")
        expect(after["spec"].get("nodeName") == node_name, f"pod not bound to {node_name}: {after['spec']}")
    finally:
        k.run("delete", "pod", "surface-legacy-bind", "-n", "default", "--wait=true", "--timeout=60s")
    return {}


JOB = """\
apiVersion: batch/v1
kind: Job
metadata:
  name: surface-pi
  namespace: default
spec:
  template:
    spec:
      restartPolicy: Never
      containers:
      - name: pi
        image: registry.invalid/surface/pi:1
        command: ["true"]
"""


def prove_batch(k: Kubectl) -> dict:
    expect("jobs.batch" in api_resources(k, "batch"), "kubectl api-resources --api-group=batch does not list jobs")
    k.fails(
        "create",
        "-f",
        "-",
        stdin=JOB.replace("restartPolicy: Never", "restartPolicy: Always").replace("surface-pi", "surface-bad"),
        needle='spec.template.spec.restartPolicy: Required value: valid values: "OnFailure", "Never"',
    )
    k.ok("create", "-f", "-", stdin=JOB)
    job = k.json("get", "job", "surface-pi", "-n", "default")
    uid = job["metadata"]["uid"]
    expect(job["metadata"]["generation"] == 1, f"job generation: {job['metadata']}")
    expect(
        job["spec"]["selector"] == {"matchLabels": {"batch.kubernetes.io/controller-uid": uid}},
        f"generated selector: {job['spec']['selector']}",
    )
    expect(job["spec"]["backoffLimit"] == 6 and job["spec"]["completions"] == 1, f"job defaults: {job['spec']}")

    def pod():
        items = k.json("get", "pods", "-n", "default", "-l", "batch.kubernetes.io/job-name=surface-pi")["items"]
        return items[0] if items else None

    p = wait_for("the Job controller to create the pod", pod)
    owner = p["metadata"]["ownerReferences"][0]
    expect(owner["kind"] == "Job" and owner["uid"] == uid, f"pod owner: {owner}")
    name = p["metadata"]["name"]
    wait_for(
        "the Job pod to be Running",
        lambda: k.json("get", "pod", name, "-n", "default")["status"].get("phase") == "Running",
    )
    wait_for(
        "job status.active == 1",
        lambda: k.json("get", "job", "surface-pi", "-n", "default").get("status", {}).get("active") == 1,
    )
    row = k.ok("get", "job", "surface-pi", "-n", "default", "--no-headers").split()
    expect(row[:3] == ["surface-pi", "Running", "0/1"], f"kubectl get job (running): {row}")

    # The fake runtime never exits a container: play the container's part.
    now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    done = {
        "status": {
            "phase": "Succeeded",
            "containerStatuses": [
                {
                    "name": "pi",
                    "image": "registry.invalid/surface/pi:1",
                    "imageID": "",
                    "ready": False,
                    "restartCount": 0,
                    "started": False,
                    "state": {"terminated": {"exitCode": 0, "reason": "Completed", "startedAt": now, "finishedAt": now}},
                }
            ],
        }
    }

    def complete():
        j = k.json("get", "job", "surface-pi", "-n", "default")
        if any(c["type"] == "Complete" and c["status"] == "True" for c in j.get("status", {}).get("conditions", [])):
            return j
        # Re-assert: the kubelet may republish its own view of the pod.
        k.run("patch", "pod", name, "-n", "default", "--subresource=status", "--type=merge", "-p", json.dumps(done))
        return None

    j = wait_for("the Job to complete", complete, timeout=90, interval=0.5)
    expect(j["status"].get("succeeded") == 1, f"job status: {j['status']}")
    expect("completionTime" in j["status"], f"job status: {j['status']}")
    row = k.ok("get", "job", "surface-pi", "-n", "default", "--no-headers").split()
    expect(row[:3] == ["surface-pi", "Complete", "1/1"], f"kubectl get job (complete): {row}")
    k.ok("wait", "--for=condition=complete", "job/surface-pi", "-n", "default", "--timeout=30s")

    # Field selector proof: BOTH matching AND non-matching `status.successful`
    # queries (so an ignored selector fails).
    hits = k.ok("get", "jobs", "-n", "default", "--field-selector=status.successful=1", "-o", "name").split()
    expect(hits == ["job.batch/surface-pi"], f"field selector status.successful=1: {hits}")
    misses = k.ok("get", "jobs", "-n", "default", "--field-selector=status.successful=0", "-o", "name").split()
    expect(misses == [], f"non-matching field selector status.successful=0 must be empty, got: {misses}")

    # `/status` subresource write attempting to alter `spec` MUST leave `spec` unchanged.
    status_attempt = json.loads(json.dumps(j))
    status_attempt["spec"]["backoffLimit"] = 99
    status_attempt["spec"]["template"]["spec"]["containers"][0]["image"] = "registry.invalid/status-mutated:9"
    k.ok("replace", "--subresource=status", "-f", "-", stdin=json.dumps(status_attempt))
    after_status = k.json("get", "job", "surface-pi", "-n", "default")
    expect(
        after_status["spec"]["backoffLimit"] == 6
        and after_status["spec"]["template"]["spec"]["containers"][0]["image"] == "registry.invalid/surface/pi:1",
        f"/status write mutated Job spec: {after_status['spec']}",
    )

    # Main write cannot change the immutable template.
    after_status["spec"]["template"]["spec"]["containers"][0]["image"] = "registry.invalid/other:2"
    k.fails("replace", "-f", "-", stdin=json.dumps(after_status), needle="spec.template: Invalid value")

    k.ok("delete", "job", "surface-pi", "-n", "default", "--wait=true", "--timeout=60s")
    k.fails("get", "job", "surface-pi", "-n", "default", needle='jobs.batch "surface-pi" not found')
    wait_for(
        "the garbage collector to delete the Job's pod",
        lambda: not k.json("get", "pods", "-n", "default", "-l", "batch.kubernetes.io/job-name=surface-pi")["items"],
        timeout=60,
    )
    return {
        "jobCompletion": "Job controller reconciled the Job to Complete 1/1; the pod's exit was written through "
        "pods/status by the gate because the server ran with --fake-runtime (the sandbox cannot start containers)",
    }


def prove_storage(k: Kubectl) -> dict:
    names = api_resources(k, "storage.k8s.io")
    want = {
        f"{r}.storage.k8s.io"
        for r in ("csidrivers", "csinodes", "csistoragecapacities", "storageclasses", "volumeattachments", "volumeattributesclasses")
    }
    expect(names == want, f"kubectl api-resources --api-group=storage.k8s.io: {sorted(names)}")

    # 1. StorageClass
    sc = (
        "apiVersion: storage.k8s.io/v1\nkind: StorageClass\nmetadata:\n  name: surface-fast\n"
        "provisioner: example.com/fast\nparameters:\n  tier: gold\n"
    )
    k.ok("create", "-f", "-", stdin=sc)
    got = k.json("get", "storageclass", "surface-fast")
    expect(
        got["reclaimPolicy"] == "Delete" and got["volumeBindingMode"] == "Immediate",
        f"StorageClass defaults: {got}",
    )
    row = k.ok("get", "sc", "surface-fast", "--no-headers").split()
    expect(row[:5] == ["surface-fast", "example.com/fast", "Delete", "Immediate", "false"], f"kubectl get sc: {row}")
    got["provisioner"] = "example.com/slow"
    k.fails("replace", "-f", "-", stdin=json.dumps(got), needle="provisioner: Invalid value")
    k.fails(
        "create",
        "-f",
        "-",
        stdin=sc.replace("surface-fast", "surface-bad").replace("example.com/fast", ""),
        needle="provisioner: Required value",
    )

    # 2. VolumeAttachment + `volumeattachments/status`
    va = (
        "apiVersion: storage.k8s.io/v1\nkind: VolumeAttachment\nmetadata:\n  name: surface-va\n"
        "spec:\n  attacher: csi.example.com\n  nodeName: node-a\n  source:\n    persistentVolumeName: pv-a\n"
    )
    k.ok("create", "-f", "-", stdin=va)
    got_va = k.json("get", "volumeattachment", "surface-va")
    bad_va = json.loads(json.dumps(got_va))
    bad_va["spec"]["nodeName"] = "node-b"
    k.fails("replace", "-f", "-", stdin=json.dumps(bad_va), needle="spec: Invalid value")
    # Write `/status` with both a valid status update and an illicit spec edit -> status updates, spec stays intact.
    va_status = json.loads(json.dumps(got_va))
    va_status["spec"]["nodeName"] = "mutated-by-status"
    va_status["status"] = {"attached": True}
    k.ok("replace", "--subresource=status", "-f", "-", stdin=json.dumps(va_status))
    after_va = k.json("get", "volumeattachment", "surface-va")
    expect(
        after_va.get("status", {}).get("attached") is True and after_va["spec"]["nodeName"] == "node-a",
        f"volumeattachments/status write failed or mutated spec: {after_va}",
    )
    k.ok("delete", "volumeattachment", "surface-va")

    # 3. CSIDriver
    cd = (
        "apiVersion: storage.k8s.io/v1\nkind: CSIDriver\nmetadata:\n  name: csi.surface.example.com\n"
        "spec:\n  attachRequired: true\n  podInfoOnMount: false\n"
    )
    k.ok("create", "-f", "-", stdin=cd)
    got_cd = k.json("get", "csidriver", "csi.surface.example.com")
    expect(got_cd["spec"].get("attachRequired") is True, f"CSIDriver round-trip: {got_cd}")
    k.ok("delete", "csidriver", "csi.surface.example.com")
    k.fails("get", "csidriver", "csi.surface.example.com", needle="not found")

    # 4. CSINode + `csinodes/status`
    cn = (
        "apiVersion: storage.k8s.io/v1\nkind: CSINode\nmetadata:\n  name: surface-csinode\n"
        "spec:\n  drivers:\n  - name: csi.surface.example.com\n    nodeID: surface-node-1\n"
        "    topologyKeys: ['topology.example.com/zone']\n"
    )
    k.ok("create", "-f", "-", stdin=cn)
    got_cn = k.json("get", "csinode", "surface-csinode")
    expect(
        len(got_cn["spec"].get("drivers") or []) == 1 and got_cn["spec"]["drivers"][0]["nodeID"] == "surface-node-1",
        f"CSINode round-trip: {got_cn}",
    )
    cn_status = json.loads(json.dumps(got_cn))
    cn_status["spec"]["drivers"] = []
    k.ok("replace", "--subresource=status", "-f", "-", stdin=json.dumps(cn_status))
    after_cn = k.json("get", "csinode", "surface-csinode")
    expect(
        len(after_cn["spec"].get("drivers") or []) == 1,
        f"csinodes/status write mutated spec: {after_cn}",
    )
    k.ok("delete", "csinode", "surface-csinode")
    k.fails("get", "csinode", "surface-csinode", needle="not found")

    # 5. CSIStorageCapacity
    cap = (
        "apiVersion: storage.k8s.io/v1\nkind: CSIStorageCapacity\nmetadata:\n  name: surface-cap\n  namespace: default\n"
        "storageClassName: surface-fast\ncapacity: 1Gi\n"
    )
    k.ok("create", "-f", "-", stdin=cap)
    got_cap = k.json("get", "csistoragecapacity", "surface-cap", "-n", "default")
    expect(
        got_cap["storageClassName"] == "surface-fast" and got_cap["capacity"] == "1Gi",
        f"CSIStorageCapacity round-trip: {got_cap}",
    )
    k.ok("delete", "csistoragecapacity", "surface-cap", "-n", "default")
    k.fails("get", "csistoragecapacity", "surface-cap", "-n", "default", needle="not found")

    # 6. VolumeAttributesClass
    vac = (
        "apiVersion: storage.k8s.io/v1\nkind: VolumeAttributesClass\nmetadata:\n  name: surface-vac\n"
        "driverName: csi.surface.example.com\nparameters:\n  iops: '3000'\n"
    )
    k.ok("create", "-f", "-", stdin=vac)
    got_vac = k.json("get", "volumeattributesclass", "surface-vac")
    expect(
        got_vac["driverName"] == "csi.surface.example.com" and got_vac["parameters"] == {"iops": "3000"},
        f"VolumeAttributesClass round-trip: {got_vac}",
    )
    k.ok("delete", "volumeattributesclass", "surface-vac")
    k.fails("get", "volumeattributesclass", "surface-vac", needle="not found")

    k.ok("delete", "storageclass", "surface-fast")
    k.fails("get", "storageclass", "surface-fast", needle='storageclasses.storage.k8s.io "surface-fast" not found')
    return {}


def prove_node(k: Kubectl) -> dict:
    expect(
        api_resources(k, "node.k8s.io") == {"runtimeclasses.node.k8s.io"},
        "kubectl api-resources --api-group=node.k8s.io does not list exactly runtimeclasses",
    )
    rc = "apiVersion: node.k8s.io/v1\nkind: RuntimeClass\nmetadata:\n  name: surface-rc\nhandler: runc\n"
    k.ok("create", "-f", "-", stdin=rc)
    row = k.ok("get", "runtimeclass", "surface-rc", "--no-headers").split()
    expect(row[:2] == ["surface-rc", "runc"], f"kubectl get runtimeclass: {row}")
    got = k.json("get", "runtimeclass", "surface-rc")
    got["handler"] = "other"
    k.fails("replace", "-f", "-", stdin=json.dumps(got), needle="handler: Invalid value")
    k.fails("create", "-f", "-", stdin=rc.replace("surface-rc", "surface-bad").replace("runc", "Not_Valid"), needle="handler: Invalid value")
    k.ok("delete", "runtimeclass", "surface-rc")
    k.fails("get", "runtimeclass", "surface-rc", needle='runtimeclasses.node.k8s.io "surface-rc" not found')
    return {}


CRD = """\
apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
metadata:
  name: widgets.surface.example.com
spec:
  group: surface.example.com
  scope: Namespaced
  names: {plural: widgets, singular: widget, kind: Widget, listKind: WidgetList, shortNames: [wd]}
  versions:
  - name: v1
    served: true
    storage: true
    schema:
      openAPIV3Schema:
        type: object
        properties:
          spec:
            type: object
            properties:
              size: {type: integer, minimum: 1}
"""


def prove_crd(k: Kubectl, restart_server) -> dict:
    expect(
        api_resources(k, "apiextensions.k8s.io") == {"customresourcedefinitions.apiextensions.k8s.io"},
        "kubectl api-resources --api-group=apiextensions.k8s.io does not list exactly customresourcedefinitions",
    )
    k.ok("create", "-f", "-", stdin=CRD)
    k.ok("wait", "--for=condition=established", "crd/widgets.surface.example.com", "--timeout=30s")
    wait_for("kubectl api-resources to list widgets", lambda: "widgets.surface.example.com" in api_resources(k, "surface.example.com"))
    widget = "apiVersion: surface.example.com/v1\nkind: Widget\nmetadata:\n  name: w1\n  namespace: default\nspec:\n  size: 3\n"
    k.ok("create", "-f", "-", stdin=widget)
    expect(k.json("get", "wd", "w1", "-n", "default")["spec"] == {"size": 3}, "custom resource round trip")
    k.fails("create", "-f", "-", stdin=widget.replace("w1", "w2").replace("size: 3", "size: 0"), needle="spec.size: Invalid value")

    # Finding 4 live proof: namespace deletion with a CR and CSIStorageCapacity,
    # then recreating the namespace exposes neither old object.
    k.ok("create", "namespace", "surface-ns-cr")
    k.ok(
        "create",
        "-f",
        "-",
        stdin=widget.replace("name: w1", "name: w-ns").replace("namespace: default", "namespace: surface-ns-cr"),
    )
    k.ok(
        "create",
        "-f",
        "-",
        stdin=(
            "apiVersion: storage.k8s.io/v1\nkind: CSIStorageCapacity\n"
            "metadata:\n  name: cap-ns\n  namespace: surface-ns-cr\n"
            "storageClassName: fast\ncapacity: 1Gi\n"
        ),
    )
    k.ok("delete", "namespace", "surface-ns-cr", "--wait=true", "--timeout=60s")
    k.fails("get", "namespace", "surface-ns-cr", needle="not found")
    k.ok("create", "namespace", "surface-ns-cr")
    expect(
        k.json("get", "widgets", "-n", "surface-ns-cr")["items"] == [],
        "stale CR survived namespace deletion and reuse",
    )
    expect(
        k.json("get", "csistoragecapacities", "-n", "surface-ns-cr")["items"] == [],
        "stale CSIStorageCapacity survived namespace deletion and reuse",
    )
    k.ok("delete", "namespace", "surface-ns-cr", "--wait=true", "--timeout=60s")

    # Finding 4 live proof: GC deletes a custom-resource dependent when its ConfigMap owner is deleted.
    k.ok("create", "configmap", "surface-gc-owner", "-n", "default")
    cm = k.json("get", "configmap", "surface-gc-owner", "-n", "default")
    gc_widget = {
        "apiVersion": "surface.example.com/v1",
        "kind": "Widget",
        "metadata": {
            "name": "w-gc",
            "namespace": "default",
            "ownerReferences": [
                {
                    "apiVersion": "v1",
                    "kind": "ConfigMap",
                    "name": "surface-gc-owner",
                    "uid": cm["metadata"]["uid"],
                    "controller": True,
                    "blockOwnerDeletion": True,
                }
            ],
        },
        "spec": {"size": 2},
    }
    k.ok("create", "-f", "-", stdin=json.dumps(gc_widget))
    k.ok("delete", "configmap", "surface-gc-owner", "-n", "default")
    wait_for(
        "GC to delete the Widget CR dependent",
        lambda: k.run("get", "widget", "w-gc", "-n", "default").returncode != 0,
        timeout=60,
    )

    # Finding 18 live proof: durable restart with CRD and live CR (`w1`) still present.
    restart_server()
    k.ok("wait", "--for=condition=established", "crd/widgets.surface.example.com", "--timeout=30s")
    after_restart = k.json("get", "wd", "w1", "-n", "default")
    expect(
        after_restart["spec"] == {"size": 3},
        f"live CR did not survive durable restart: {after_restart}",
    )

    # Delete the CRD while `w1` is still live (tests CRD deletion cleanup, not pre-deleted CR).
    k.ok("delete", "crd", "widgets.surface.example.com", "--wait=true", "--timeout=60s")
    k.fails("get", "crd", "widgets.surface.example.com", needle="not found")
    return {"durableRestartWithLiveCR": True}


def prove_scheduling(k: Kubectl) -> dict:
    items = {
        i["metadata"]["name"]: (i["value"], i.get("globalDefault", False), i.get("preemptionPolicy"), i.get("description"))
        for i in k.json("get", "priorityclasses")["items"]
    }
    want = {
        "system-cluster-critical": (
            2000000000,
            False,
            "PreemptLowerPriority",
            "Used for system critical pods that must run in the cluster, but can be moved to another node if necessary.",
        ),
        "system-node-critical": (
            2000001000,
            False,
            "PreemptLowerPriority",
            "Used for system critical pods that must not be moved from their current node.",
        ),
    }
    expect(items == want, f"system PriorityClasses: {items}")
    k.fails("delete", "priorityclass", "system-cluster-critical", needle="this is a system priority class and cannot be deleted")
    pod = (
        "apiVersion: v1\nkind: Pod\nmetadata:\n  name: surface-critical\n  namespace: kube-system\n"
        "spec:\n  priorityClassName: system-cluster-critical\n  containers:\n  - name: c\n    image: registry.invalid/surface/pause:1\n"
    )
    k.ok("create", "-f", "-", stdin=pod)
    got = k.json("get", "pod", "surface-critical", "-n", "kube-system")
    expect(got["spec"].get("priority") == 2000000000, f"pod priority: {got['spec'].get('priority')}")
    wait_for(
        "the critical pod to be Running",
        lambda: k.json("get", "pod", "surface-critical", "-n", "kube-system")["status"].get("phase") == "Running",
    )
    k.ok("delete", "pod", "surface-critical", "-n", "kube-system", "--wait=true", "--timeout=60s")
    k.fails("get", "pod", "surface-critical", "-n", "kube-system", needle="not found")
    return {}


SVM = """\
apiVersion: storagemigration.k8s.io/v1
kind: StorageVersionMigration
metadata:
  name: surface-svm
spec:
  resource:
    group: ""
    resource: configmaps
"""


def svm_conditions(obj: dict) -> dict:
    return {c["type"]: c for c in (obj.get("status") or {}).get("conditions") or []}


def prove_storagemigration(k: Kubectl) -> dict:
    expect(
        api_resources(k, "storagemigration.k8s.io") == {"storageversionmigrations.storagemigration.k8s.io"},
        "kubectl api-resources --api-group=storagemigration.k8s.io does not list exactly storageversionmigrations",
    )
    # A target object that predates the migration must be rewritten by it
    # (its resourceVersion moves even though nothing in it changed).
    k.run("delete", "configmap", "surface-svm-target", "-n", "default", "--ignore-not-found=true")
    k.ok("create", "configmap", "surface-svm-target", "-n", "default", "--from-literal=k=v")
    target_rv = k.json("get", "configmap", "surface-svm-target", "-n", "default")["metadata"]["resourceVersion"]
    k.ok("create", "-f", "-", stdin=SVM)

    def finished(name: str, cond: str):
        def probe():
            got = k.json("get", "storageversionmigration", name)
            c = svm_conditions(got).get(cond)
            return got if c and c.get("status") == "True" else None

        return probe

    got = wait_for("StorageVersionMigration surface-svm to succeed", finished("surface-svm", "Succeeded"), timeout=60)
    conds = svm_conditions(got)
    rv = (got.get("status") or {}).get("resourceVersion", "")
    expect(rv.isdigit() and int(rv) > 0, f"status.resourceVersion not stamped: {got.get('status')}")
    expect("Failed" not in conds, f"unexpected Failed condition: {conds}")
    expect(conds.get("Running", {}).get("status") == "False", f"Running must be False once Succeeded: {conds}")
    target = k.json("get", "configmap", "surface-svm-target", "-n", "default")
    expect(
        int(target["metadata"]["resourceVersion"]) > int(target_rv) and target.get("data") == {"k": "v"},
        f"the migration did not rewrite configmap surface-svm-target (resourceVersion {target_rv} -> {target['metadata']['resourceVersion']})",
    )
    k.ok("delete", "configmap", "surface-svm-target", "-n", "default")
    row = k.ok("get", "storageversionmigration", "surface-svm", "--no-headers").split()
    expect(row[:1] == ["surface-svm"], f"kubectl get storageversionmigration: {row}")
    got["spec"]["resource"]["resource"] = "secrets"
    k.fails("replace", "-f", "-", stdin=json.dumps(got), needle="field is immutable")

    bad = SVM.replace("surface-svm", "surface-svm-unknown").replace('group: ""', "group: surface.invalid").replace(
        "configmaps", "widgets"
    )
    k.ok("create", "-f", "-", stdin=bad)
    # The migrator retries missing resources for a minute to allow discovery
    # to catch up with new CRDs. Allow two retry periods to observe the write
    # after the grace period (rk-controller-manager/storageversionmigrator.rs).
    discovery_grace, retry = 60, 5
    failed = wait_for(
        "StorageVersionMigration surface-svm-unknown to fail", finished("surface-svm-unknown", "Failed"),
        timeout=discovery_grace + 2 * retry, interval=1,
    )
    expect(svm_conditions(failed)["Failed"].get("reason") == "StorageVersionMigrationFailed",
           f"unexpected migration failure: {failed.get('status')}")
    expect(
        "Succeeded" not in svm_conditions(failed) and not (failed.get("status") or {}).get("resourceVersion"),
        f"unknown resource must fail without a resourceVersion: {failed.get('status')}",
    )
    k.fails("create", "-f", "-", stdin=SVM.replace("surface-svm", "surface-svm-empty").replace("configmaps", '""'), needle="spec.resource.resource: Required value")

    k.ok("delete", "storageversionmigration", "surface-svm", "surface-svm-unknown")
    k.fails("get", "storageversionmigration", "surface-svm", needle='storageversionmigrations.storagemigration.k8s.io "surface-svm" not found')
    return {"resourceVersion": rv}


def prove_worker_a_checks(k: Kubectl) -> dict:
    """Release-gate checks that verify Worker A's R2 findings (3, 7, 11, 14).

    Runs all four independently and fails clearly naming each missing behavior
    so combining Worker A's and Worker B's commits turns the whole gate green.
    """
    errs: list[str] = []

    # 1. Default StorageClass on a PVC (Worker A Finding 11)
    default_sc = (
        "apiVersion: storage.k8s.io/v1\nkind: StorageClass\nmetadata:\n  name: surface-default-sc\n"
        "  annotations:\n    storageclass.kubernetes.io/is-default-class: 'true'\n"
        "provisioner: example.com/default\n"
    )
    pvc_yaml = (
        "apiVersion: v1\nkind: PersistentVolumeClaim\nmetadata:\n  name: surface-default-pvc\n  namespace: default\n"
        "spec:\n  accessModes: [ReadWriteOnce]\n  resources:\n    requests:\n      storage: 1Gi\n"
    )
    try:
        k.ok("create", "-f", "-", stdin=default_sc)
        k.ok("create", "-f", "-", stdin=pvc_yaml)
        pvc = k.json("get", "pvc", "surface-default-pvc", "-n", "default")
        if pvc["spec"].get("storageClassName") != "surface-default-sc":
            errs.append(
                f"default StorageClass on PVC not applied (needs worker A Finding 11): got storageClassName={pvc['spec'].get('storageClassName')!r}"
            )
    except Failure as e:
        errs.append(f"default StorageClass check (needs worker A Finding 11): {e}")
    finally:
        k.run("delete", "pvc", "surface-default-pvc", "-n", "default", "--ignore-not-found=true")
        k.run("delete", "storageclass", "surface-default-sc", "--ignore-not-found=true")

    # 2. RuntimeClass on an actual scheduled Pod (R2 Finding 7 + R3 P1-2 + P2-2)
    rc_yaml = (
        "apiVersion: node.k8s.io/v1\nkind: RuntimeClass\nmetadata:\n  name: surface-rc-pod\n"
        "handler: kata-unavailable\noverhead:\n  podFixed:\n    cpu: 100m\n"
        "scheduling:\n  tolerations:\n  - key: surface-rc-tol\n    operator: Exists\n    effect: NoSchedule\n"
    )
    bad_rc_pod = (
        "apiVersion: v1\nkind: Pod\nmetadata:\n  name: surface-bad-rc-pod\n  namespace: default\n"
        "spec:\n  runtimeClassName: does-not-exist-rc\n  containers:\n  - name: c\n    image: registry.invalid/surface/pause:1\n"
    )
    good_rc_pod = (
        "apiVersion: v1\nkind: Pod\nmetadata:\n  name: surface-good-rc-pod\n  namespace: default\n"
        "spec:\n  runtimeClassName: surface-rc-pod\n"
        "  containers:\n  - name: c\n    image: registry.invalid/surface/pause:1\n"
    )
    try:
        k.ok("create", "-f", "-", stdin=rc_yaml)
        r_bad = k.run("create", "-f", "-", stdin=bad_rc_pod)
        if r_bad.returncode == 0:
            errs.append("Pod referencing missing RuntimeClass was accepted")
            k.run("delete", "pod", "surface-bad-rc-pod", "-n", "default", "--ignore-not-found=true")
        else:
            st_code, st_body, _ = k.api_post(
                "/api/v1/namespaces/default/pods",
                {
                    "apiVersion": "v1",
                    "kind": "Pod",
                    "metadata": {"name": "surface-bad-rc-pod", "namespace": "default"},
                    "spec": {
                        "runtimeClassName": "does-not-exist-rc",
                        "containers": [{"name": "c", "image": "registry.invalid/surface/pause:1"}],
                    },
                },
            )
            if (
                st_code != 403
                or st_body.get("kind") != "Status"
                or st_body.get("status") != "Failure"
                or st_body.get("reason") != "Forbidden"
                or st_body.get("code") != 403
                or 'RuntimeClass "does-not-exist-rc" not found' not in st_body.get("message", "")
            ):
                errs.append(
                    f"missing RuntimeClass rejection did not return structured Forbidden Status: http={st_code}, status={st_body!r}"
                )
        k.ok("create", "-f", "-", stdin=good_rc_pod)
        pod = wait_for(
            "surface-good-rc-pod scheduled",
            lambda: (
                p
                if (p := k.json("get", "pod", "surface-good-rc-pod", "-n", "default"))["spec"].get("nodeName")
                else None
            ),
            timeout=30.0,
        )
        if pod["spec"].get("overhead", {}).get("cpu") != "100m":
            errs.append(
                f"RuntimeClass overhead not applied to scheduled Pod: got overhead={pod['spec'].get('overhead')!r}"
            )
        tols = pod["spec"].get("tolerations") or []
        if not any(t.get("key") == "surface-rc-tol" for t in tols):
            errs.append(
                f"RuntimeClass scheduling toleration not applied to scheduled Pod: got tolerations={tols!r}"
            )
        # Non-default unavailable handler MUST fail sandbox creation with
        # FailedCreatePodSandBox mentioning the handler rather than silently
        # starting on the default sandbox.
        def sandbox_failed_event():
            ev_list = k.json(
                "get",
                "events",
                "-n",
                "default",
                "--field-selector=involvedObject.name=surface-good-rc-pod",
            )
            for item in ev_list.get("items", []):
                if item.get("reason") == "FailedCreatePodSandBox" and "kata-unavailable" in item.get("message", ""):
                    return item
            return None

        wait_for("FailedCreatePodSandBox event for kata-unavailable", sandbox_failed_event, timeout=30.0)
        pod_after = k.json("get", "pod", "surface-good-rc-pod", "-n", "default")
        if pod_after.get("status", {}).get("phase") == "Running":
            errs.append(
                f"Pod with unavailable RuntimeClass handler silently entered Running: {pod_after.get('status')!r}"
            )
    except Failure as e:
        errs.append(f"RuntimeClass Pod check: {e}")
    finally:
        k.run("delete", "pod", "surface-good-rc-pod", "-n", "default", "--ignore-not-found=true", "--force", "--grace-period=0")
        k.run("delete", "pod", "surface-bad-rc-pod", "-n", "default", "--ignore-not-found=true")
        k.run("delete", "runtimeclass", "surface-rc-pod", "--ignore-not-found=true")

    # 3. Strategy `Warning:` header on CSIDriver tokenRequests without serviceAccountTokenInSecrets (R2 Finding 14 + R3 P2-2)
    warn_cd = (
        "apiVersion: storage.k8s.io/v1\nkind: CSIDriver\nmetadata:\n  name: warn.surface.example.com\n"
        "spec:\n  tokenRequests:\n  - audience: warn.example.com\n"
    )
    expected_cd_warn = (
        "spec.serviceAccountTokenInSecrets is unset; if supported by this CSI driver, "
        "set to true to prevent possible logging of tokens in volume attributes"
    )
    expected_cd_warn_line = f"Warning: {expected_cd_warn}"
    try:
        _, err = k.ok_with_stderr("create", "-f", "-", stdin=warn_cd)
        if not any(line.strip() == expected_cd_warn_line for line in err.splitlines()):
            errs.append(
                f"missing exact CSIDriver Warning line: expected {expected_cd_warn_line!r}, stderr={err!r}"
            )
    except Failure as e:
        errs.append(f"Warning header check: {e}")
    finally:
        k.run("delete", "csidriver", "warn.surface.example.com", "--ignore-not-found=true")

    # 4. Empty `inlineVolumeSpec: {}` rejected on VolumeAttachment (R2 Finding 3 + R3 P2-2)
    bad_inline_va = (
        "apiVersion: storage.k8s.io/v1\nkind: VolumeAttachment\nmetadata:\n  name: surface-bad-inline-va\n"
        "spec:\n  attacher: csi.example.com\n  nodeName: node-a\n  source:\n    inlineVolumeSpec: {}\n"
    )
    try:
        r_inline = k.run("create", "-f", "-", stdin=bad_inline_va)
        if r_inline.returncode == 0:
            errs.append("VolumeAttachment with empty inlineVolumeSpec: {} was accepted")
            k.run("delete", "volumeattachment", "surface-bad-inline-va", "--ignore-not-found=true")
        else:
            st_code, st_body, _ = k.api_post(
                "/apis/storage.k8s.io/v1/volumeattachments",
                {
                    "apiVersion": "storage.k8s.io/v1",
                    "kind": "VolumeAttachment",
                    "metadata": {"name": "surface-bad-inline-va"},
                    "spec": {
                        "attacher": "csi.example.com",
                        "nodeName": "node-a",
                        "source": {"inlineVolumeSpec": {}},
                    },
                },
            )
            causes = (st_body.get("details") or {}).get("causes") or []
            has_csi_required = any(
                c.get("field") == "spec.source.inlineVolumeSpec.csi"
                and c.get("reason") == "FieldValueRequired"
                for c in causes
            )
            if (
                st_code != 422
                or st_body.get("kind") != "Status"
                or st_body.get("status") != "Failure"
                or st_body.get("reason") != "Invalid"
                or st_body.get("code") != 422
                or not has_csi_required
            ):
                errs.append(
                    f"empty inlineVolumeSpec rejection did not return structured Invalid Status with spec.source.inlineVolumeSpec.csi cause: http={st_code}, status={st_body!r}"
                )
    except Failure as e:
        errs.append(f"inline-volume rejection check: {e}")
    finally:
        k.run("delete", "volumeattachment", "surface-bad-inline-va", "--ignore-not-found=true")

    if errs:
        raise Failure("; ".join(errs))
    return {"checks": ["defaultStorageClassOnPVC", "runtimeClassOnPod", "strategyWarningHeader", "inlineVolumeSpecRejected"]}


def start_server(binary: Path, work: Path, port: int, boot_idx: int) -> tuple[subprocess.Popen, Path]:
    data = work / "data"
    data.mkdir(parents=True, exist_ok=True)
    cmd = [
        str(binary),
        "server",
        "--single-node",
        "--fake-runtime",
        "--data-dir",
        str(data),
        "--bind-addr",
        f"127.0.0.1:{port}",
        "--wal-fdatasync",
        "--allow-volatile-wal",
        "--wal-segment-mib",
        "4",
        "--wal-slots",
        "4",
        "--no-metrics",
        "--no-proxy",
    ]
    log_path = work / (f"server.log" if boot_idx == 0 else f"server-{boot_idx}.log")
    log = open(log_path, "wb")
    proc = subprocess.Popen(cmd, stdout=log, stderr=subprocess.STDOUT, start_new_session=True)
    return proc, data / "admin.kubeconfig"


def stop_server(proc: subprocess.Popen) -> None:
    if proc.poll() is None:
        try:
            os.killpg(proc.pid, signal.SIGTERM)
            proc.wait(timeout=20)
        except (ProcessLookupError, subprocess.TimeoutExpired):
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            proc.wait(timeout=10)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--server-bin", type=Path, required=True, help="release rustkube-server-single binary")
    ap.add_argument("--kubectl", type=Path, help="kubectl binary (default: the pinned v1.37 of the skew harness)")
    ap.add_argument("--report", type=Path, help="write the JSON report here")
    ap.add_argument(
        "--served-out",
        type=Path,
        help="write the served discovery snapshot here (input of `cargo xtask regen-surface --served`)",
    )
    ap.add_argument("--work-dir", type=Path, help="keep server data and logs here (default: a removed temp dir)")
    args = ap.parse_args()

    binary = args.server_bin.resolve()
    if not os.access(binary, os.X_OK):
        raise SystemExit(f"not an executable: {binary}")
    kubectl = args.kubectl or install.resolve(install.default_cache_dir(), "kubectl", "1.37")
    fixture = json.loads((HERE / "surface.json").read_text())
    statuses = surface.graph_statuses()

    work = args.work_dir or Path(tempfile.mkdtemp(prefix="served-surface-"))
    work.mkdir(parents=True, exist_ok=True)
    kube_log: list[dict] = []
    report: dict = {
        "gate": "served-surface",
        "serverBinary": {"path": str(binary), "sha256": hashlib.sha256(binary.read_bytes()).hexdigest()},
        "upstream": fixture["upstream"]["kubernetesVersion"],
        "failures": [],
        "groups": {},
    }
    port = free_port()
    state = {"proc": None, "boot": 0}
    proc, kubeconfig = start_server(binary, work, port, 0)
    state["proc"] = proc
    started = time.monotonic()
    try:
        k = Kubectl(kubectl, kubeconfig, work / "kubectl-cache", kube_log)
        report["kubectlVersion"] = json.loads(
            subprocess.run([str(kubectl), "version", "--client", "-o", "json"], capture_output=True, text=True, check=True).stdout
        )["clientVersion"]["gitVersion"]

        def wait_ready():
            p = state["proc"]
            log_file = work / ("server.log" if state["boot"] == 0 else f"server-{state['boot']}.log")

            def ready():
                if p.poll() is not None:
                    raise Failure(f"server exited with {p.returncode}: see {log_file}")
                return kubeconfig.exists() and k.run("get", "--raw", "/readyz").returncode == 0

            wait_for("the server to be ready", ready, timeout=60)

        def restart_server():
            stop_server(state["proc"])
            state["boot"] += 1
            new_proc, _ = start_server(binary, work, port, state["boot"])
            state["proc"] = new_proc
            wait_ready()

        wait_ready()
        kube_log.clear()
        report["serverVersion"] = k.raw("/version")["gitVersion"]

        served = discover(k)
        if args.served_out:
            args.served_out.parent.mkdir(parents=True, exist_ok=True)
            args.served_out.write_text(surface.dump(served))
        failures, tally = surface.compare(fixture, served, statuses)
        report["surface"] = {
            "served": len(tally["served"]),
            "missing": tally["missing"],
            "missingByOwner": tally["missingByOwner"],
            "byGroupVersion": tally["byGroupVersion"],
            "addons": tally["addons"],
        }
        report["failures"] += [f"surface: {f}" for f in failures]

        proofs = (
            ("core-legacy", lambda kk: prove_core_legacy(kk)),
            ("batch", lambda kk: prove_batch(kk)),
            ("storage.k8s.io", lambda kk: prove_storage(kk)),
            ("node.k8s.io", lambda kk: prove_node(kk)),
            ("apiextensions.k8s.io", lambda kk: prove_crd(kk, restart_server)),
            ("scheduling.k8s.io", lambda kk: prove_scheduling(kk)),
            ("storagemigration.k8s.io", lambda kk: prove_storagemigration(kk)),
            ("worker-a-checks", lambda kk: prove_worker_a_checks(kk)),
        )
        for group, proof in proofs:
            mark = len(kube_log)
            entry: dict = {"ok": False}
            try:
                entry.update(proof(k))
                entry["ok"] = True
            except (Failure, subprocess.TimeoutExpired, KeyError, IndexError, json.JSONDecodeError) as e:
                report["failures"].append(f"{group}: {type(e).__name__}: {e}")
            entry["requests"] = kube_log[mark:]
            report["groups"][group] = entry
    except Failure as e:
        report["failures"].append(str(e))
    finally:
        if state["proc"] is not None:
            stop_server(state["proc"])
        report["seconds"] = round(time.monotonic() - started, 1)
        report["ok"] = not report["failures"]
        if args.report:
            args.report.parent.mkdir(parents=True, exist_ok=True)
            args.report.write_text(json.dumps(report, indent=2) + "\n")
        if not report["ok"]:
            log = work / ("server.log" if state["boot"] == 0 else f"server-{state['boot']}.log")
            if log.exists():
                sys.stderr.write(f"--- last lines of {log} ---\n" + "\n".join(log.read_text(errors="replace").splitlines()[-30:]) + "\n")
        if args.work_dir is None and report["ok"]:
            shutil.rmtree(work, ignore_errors=True)

    s = report.get("surface", {})
    print(
        f"served-surface: {s.get('served', '?')} served, {len(s.get('missing', []))} missing; proofs: "
        + ", ".join(f"{g}={'ok' if e['ok'] else 'FAIL'}" for g, e in report["groups"].items())
        + f" ({report['seconds']}s)"
    )
    for f in report["failures"]:
        print(f"FAIL {f}", file=sys.stderr)
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
