#!/usr/bin/env python3
"""Served-surface gate against the RELEASE `rustkube-server-single` binary.

Rule 1 of the definition of done: a build-graph node is `done` only when what
it built is reachable through the shipped server. This gate starts the release
binary exactly as an operator would (`server --single-node`), and with the real
pinned `kubectl` v1.37:

1. reads legacy discovery and applies `surface.compare` against
   `surface.json` (the same rules as the tier-1 test
   `crates/rustkube-server-single/tests/suite/served_surface.rs`);
2. re-checks every `reopen` ledger entry live (its group-version or resource
   must still answer 404 / be absent from discovery);
3. proves each newly served group with real requests: `kubectl api-resources`
   lists it and a representative object makes a create + get + delete round
   trip (a Job reconciled to completion by the in-process Job controller, a
   StorageClass, a RuntimeClass, a CustomResourceDefinition plus one custom
   resource, the two system PriorityClasses and a pod using
   `system-cluster-critical`), together with the rejected writes that show
   the upstream validation is wired (not metadata-only).

The sandbox this gate runs in cannot start containers (no root, no user
namespaces), so the server runs with `--fake-runtime`: the Job's pod is
created, scheduled and reported Running by the real scheduler + kubelet over
the fake runtime, and the gate then plays the container's part by writing
`status.phase: Succeeded` through `pods/status`. Everything else (API,
admission, Job controller, garbage collection) is the shipped code. The
report states this as `jobCompletion`.

Writes a JSON report (`--report`); exit status 0 only when every check
passed.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[1]
sys.path.insert(0, str(HERE))
import surface  # noqa: E402

sys.path.insert(0, str(REPO_ROOT / "tools" / "kubectl-skew-harness"))
from skewharness import install  # noqa: E402

NOT_FOUND = "the server could not find the requested resource"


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

    def fails(self, *args: str, needle: str, stdin: str | None = None) -> str:
        r = self.run(*args, stdin=stdin)
        out = r.stderr + r.stdout
        if r.returncode == 0 or needle not in out:
            raise Failure(f"kubectl {' '.join(args)}: expected failure containing {needle!r}, got exit {r.returncode}: {out.strip()}")
        return out.strip()

    def json(self, *args: str) -> dict:
        return json.loads(self.ok(*args, "-o", "json"))

    def raw(self, path: str) -> dict:
        return json.loads(self.ok("get", "--raw", path))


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


def check_reopen(k: Kubectl, fixture: dict, served: dict) -> list[dict]:
    """Every `reopen` entry is still unserved; record the live response."""
    out = []
    probed: dict[str, str] = {}
    for key, entry in fixture.get("reopen", {}).items():
        gv, name = surface.split_key(key, fixture["upstream"]["resources"])
        expect(name not in served["resources"].get(gv, {}), f"{key}: in the reopen ledger but served")
        if gv not in served["resources"]:
            path = f"/apis/{gv}" if "/" in gv else f"/api/{gv}"
            if path not in probed:
                probed[path] = k.fails("get", "--raw", path, needle=NOT_FOUND)
            live = f"GET {path} -> {probed[path]}"
        else:
            live = f"absent from the served {gv} discovery document"
        out.append({"resource": key, "node": entry["node"], "live": live})
    return out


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
    hits = k.ok("get", "jobs", "-n", "default", "--field-selector=status.successful=1", "-o", "name").split()
    expect(hits == ["job.batch/surface-pi"], f"field selector status.successful=1: {hits}")

    # A status write cannot change the spec; a main write cannot change the template.
    j["spec"]["template"]["spec"]["containers"][0]["image"] = "registry.invalid/other:2"
    k.fails("replace", "-f", "-", stdin=json.dumps(j), needle="spec.template: Invalid value")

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
    va = (
        "apiVersion: storage.k8s.io/v1\nkind: VolumeAttachment\nmetadata:\n  name: surface-va\n"
        "spec:\n  attacher: csi.example.com\n  nodeName: node-a\n  source:\n    persistentVolumeName: pv-a\n"
    )
    k.ok("create", "-f", "-", stdin=va)
    got_va = k.json("get", "volumeattachment", "surface-va")
    got_va["spec"]["nodeName"] = "node-b"
    k.fails("replace", "-f", "-", stdin=json.dumps(got_va), needle="spec: Invalid value")
    k.ok("delete", "volumeattachment", "surface-va")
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


def prove_crd(k: Kubectl) -> dict:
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
    k.ok("delete", "widget", "w1", "-n", "default")
    k.fails("get", "widget", "w1", "-n", "default", needle='widgets.surface.example.com "w1" not found')
    k.ok("delete", "crd", "widgets.surface.example.com", "--wait=true", "--timeout=60s")
    k.fails("get", "crd", "widgets.surface.example.com", needle="not found")
    return {}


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


PROOFS = (
    ("batch", prove_batch),
    ("storage.k8s.io", prove_storage),
    ("node.k8s.io", prove_node),
    ("apiextensions.k8s.io", prove_crd),
    ("scheduling.k8s.io", prove_scheduling),
)


def start_server(binary: Path, work: Path) -> tuple[subprocess.Popen, Path]:
    data = work / "data"
    data.mkdir(parents=True)
    cmd = [
        str(binary),
        "server",
        "--single-node",
        "--fake-runtime",
        "--ephemeral",
        "--data-dir",
        str(data),
        "--bind-addr",
        f"127.0.0.1:{free_port()}",
        "--no-metrics",
        "--no-proxy",
    ]
    log = open(work / "server.log", "wb")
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
    proc, kubeconfig = start_server(binary, work)
    started = time.monotonic()
    try:
        k = Kubectl(kubectl, kubeconfig, work / "kubectl-cache", kube_log)
        report["kubectlVersion"] = json.loads(
            subprocess.run([str(kubectl), "version", "--client", "-o", "json"], capture_output=True, text=True, check=True).stdout
        )["clientVersion"]["gitVersion"]

        def ready():
            if proc.poll() is not None:
                raise Failure(f"server exited with {proc.returncode}: see {work / 'server.log'}")
            return kubeconfig.exists() and k.run("get", "--raw", "/readyz").returncode == 0

        wait_for("the server to be ready", ready, timeout=60)
        kube_log.clear()
        report["serverVersion"] = k.raw("/version")["gitVersion"]

        served = discover(k)
        failures, tally = surface.compare(fixture, served, statuses)
        report["surface"] = {
            "served": len(tally["served"]),
            "expectedMissing": tally["expectedMissing"],
            "reopen": tally["reopen"],
            "byGroupVersion": tally["byGroupVersion"],
        }
        report["failures"] += [f"surface: {f}" for f in failures]
        try:
            report["reopenLive"] = check_reopen(k, fixture, served)
        except Failure as e:
            report["failures"].append(f"reopen: {e}")
        for group, proof in PROOFS:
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
        stop_server(proc)
        report["seconds"] = round(time.monotonic() - started, 1)
        report["ok"] = not report["failures"]
        if args.report:
            args.report.parent.mkdir(parents=True, exist_ok=True)
            args.report.write_text(json.dumps(report, indent=2) + "\n")
        if not report["ok"]:
            log = work / "server.log"
            if log.exists():
                sys.stderr.write(f"--- last lines of {log} ---\n" + "\n".join(log.read_text(errors="replace").splitlines()[-30:]) + "\n")
        if args.work_dir is None and report["ok"]:
            shutil.rmtree(work, ignore_errors=True)

    s = report.get("surface", {})
    print(
        f"served-surface: {s.get('served', '?')} served, {len(s.get('expectedMissing', []))} expected-missing, "
        f"{len(s.get('reopen', []))} in the reopen ledger; proofs: "
        + ", ".join(f"{g}={'ok' if e['ok'] else 'FAIL'}" for g, e in report["groups"].items())
        + f" ({report['seconds']}s)"
    )
    for f in report["failures"]:
        print(f"FAIL {f}", file=sys.stderr)
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
