#!/usr/bin/env python3
"""Shipped-server gate of build-graph node `rk-controllers-rest`.

See `run.sh` for what is checked. Every check appends one entry to the JSON
report: `{"name", "status": "pass" | "fail" | "blocked", "detail"}`. A
`blocked` entry names a capability the shipped binary lacks; it is never
counted as a pass (exit status 2).
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
SKEW_DIR = REPO_ROOT / "tools" / "kubectl-skew-harness"
NODE_NAME = "gate-node"
NS = "default"


class CheckFailed(Exception):
    pass


class Blocked(Exception):
    pass


def expect(cond: object, msg: str) -> None:
    if not cond:
        raise CheckFailed(msg)


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def until(what: str, timeout: float, probe, interval: float = 0.5):
    deadline = time.monotonic() + timeout
    last: object = None
    while True:
        try:
            last = probe()
        except CheckFailed as e:  # a probe may assert; keep the last reason
            last = None
            what = f"{what} ({e})"
        if last:
            return last
        if time.monotonic() >= deadline:
            raise CheckFailed(f"timed out after {timeout:.0f}s: {what}")
        time.sleep(interval)


class Kubectl:
    def __init__(self, binary: Path, kubeconfig: Path, home: Path):
        self.binary = binary
        self.kubeconfig = kubeconfig
        self.env = {**os.environ, "HOME": str(home), "KUBECONFIG": str(kubeconfig)}

    def run(self, *args: str, stdin: str | None = None, timeout: float = 60.0) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [str(self.binary), *args],
            input=stdin,
            capture_output=True,
            text=True,
            env=self.env,
            timeout=timeout,
            check=False,
        )

    def ok(self, *args: str, stdin: str | None = None) -> str:
        res = self.run(*args, stdin=stdin)
        expect(res.returncode == 0, f"kubectl {' '.join(args)} failed: {res.stderr.strip()}")
        return res.stdout

    def json(self, *args: str) -> dict:
        return json.loads(self.ok(*args, "-o", "json"))

    def get_or_none(self, *args: str) -> dict | None:
        res = self.run("get", *args, "-o", "json")
        if res.returncode != 0:
            expect("NotFound" in res.stderr or "not found" in res.stderr, f"kubectl get {' '.join(args)}: {res.stderr.strip()}")
            return None
        return json.loads(res.stdout)

    def apply(self, doc: dict) -> None:
        self.ok("apply", "-f", "-", stdin=json.dumps(doc))

    def create(self, doc: dict) -> subprocess.CompletedProcess[str]:
        return self.run("create", "-f", "-", stdin=json.dumps(doc))


# --------------------------------------------------------------- CronJob


def cronjob_doc(name: str, policy: str) -> dict:
    return {
        "apiVersion": "batch/v1",
        "kind": "CronJob",
        "metadata": {"name": name, "namespace": NS},
        "spec": {
            "schedule": "* * * * *",
            "concurrencyPolicy": policy,
            "jobTemplate": {
                "spec": {
                    "template": {
                        "spec": {
                            "restartPolicy": "Never",
                            # Never finishes: the Job of one schedule time is
                            # still active at the next one.
                            "containers": [{"name": "c", "image": "busybox:1.36", "command": ["sleep", "3600"]}],
                        }
                    }
                }
            },
        },
    }


def owned_jobs(k: Kubectl, cronjob: dict) -> list[dict]:
    uid = cronjob["metadata"]["uid"]
    jobs = k.json("get", "jobs", "-n", NS)["items"]
    return [
        j
        for j in jobs
        if any(o.get("uid") == uid and o.get("controller") for o in j["metadata"].get("ownerReferences", []))
        and "deletionTimestamp" not in j["metadata"]
    ]


def check_cronjobs(k: Kubectl) -> str:
    policies = {"cj-allow": "Allow", "cj-forbid": "Forbid", "cj-replace": "Replace"}
    for name, policy in policies.items():
        k.apply(cronjob_doc(name, policy))
    first: dict[str, str] = {}

    def all_have_a_job() -> bool:
        for name in policies:
            jobs = owned_jobs(k, k.json("get", "cronjob", name, "-n", NS))
            if not jobs:
                return False
            first.setdefault(name, jobs[0]["metadata"]["name"])
        return True

    until("every CronJob created its first Job", 80, all_have_a_job, interval=1.0)
    first_schedule = {
        name: k.json("get", "cronjob", name, "-n", NS)["status"].get("lastScheduleTime") for name in policies
    }
    expect(all(first_schedule.values()), f"status.lastScheduleTime not set: {first_schedule}")

    def second_tick() -> bool:
        return all(
            k.json("get", "cronjob", name, "-n", NS)["status"].get("lastScheduleTime") != first_schedule[name]
            for name in ("cj-allow", "cj-replace")
        )

    until("the next schedule time was processed", 80, second_tick, interval=1.0)
    # Forbid never advances lastScheduleTime while its Job runs; give its
    # sync of the same tick a moment.
    time.sleep(3.0)

    out = {}
    cj = k.json("get", "cronjob", "cj-allow", "-n", NS)
    jobs = owned_jobs(k, cj)
    expect(len(jobs) == 2, f"Allow: expected 2 concurrent Jobs, got {[j['metadata']['name'] for j in jobs]}")
    expect(len(cj["status"].get("active", [])) == 2, f"Allow: status.active = {cj['status'].get('active')}")
    out["Allow"] = sorted(j["metadata"]["name"] for j in jobs)

    cj = k.json("get", "cronjob", "cj-forbid", "-n", NS)
    jobs = owned_jobs(k, cj)
    names = [j["metadata"]["name"] for j in jobs]
    expect(names == [first["cj-forbid"]], f"Forbid: expected only the first Job {first['cj-forbid']}, got {names}")
    expect(cj["status"].get("lastScheduleTime") == first_schedule["cj-forbid"], "Forbid: lastScheduleTime advanced")
    events = k.json("get", "events", "-n", NS)["items"]
    skipped = [
        e
        for e in events
        if e.get("reason") == "JobAlreadyActive" and e.get("involvedObject", {}).get("name") == "cj-forbid"
    ]
    expect(skipped, "Forbid: no JobAlreadyActive event")
    out["Forbid"] = names

    cj = k.json("get", "cronjob", "cj-replace", "-n", NS)
    jobs = owned_jobs(k, cj)
    names = [j["metadata"]["name"] for j in jobs]
    expect(len(names) == 1 and names[0] != first["cj-replace"], f"Replace: first {first['cj-replace']}, now {names}")
    expect(len(cj["status"].get("active", [])) == 1, f"Replace: status.active = {cj['status'].get('active')}")
    out["Replace"] = {"replaced": first["cj-replace"], "running": names[0]}

    table = k.ok("get", "cronjobs", "-n", NS)
    expect("LAST SCHEDULE" in table and "cj-allow" in table, f"kubectl get cronjobs table: {table!r}")
    for name in policies:
        k.ok("delete", "cronjob", name, "-n", NS, "--wait=false")
    return json.dumps(out)


# ------------------------------------------------------------------- CSR


def make_csr(workdir: Path, name: str, subject: str, san: str | None) -> str:
    key = workdir / f"{name}.key"
    csr = workdir / f"{name}.csr"
    subprocess.run(
        ["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(key)],
        check=True,
        capture_output=True,
    )
    cmd = ["openssl", "req", "-new", "-key", str(key), "-subj", subject, "-out", str(csr)]
    if san:
        cmd += ["-addext", f"subjectAltName={san}"]
    subprocess.run(cmd, check=True, capture_output=True)
    return base64.b64encode(csr.read_bytes()).decode()


def csr_doc(name: str, request: str, signer: str, usages: list[str]) -> dict:
    return {
        "apiVersion": "certificates.k8s.io/v1",
        "kind": "CertificateSigningRequest",
        "metadata": {"name": name},
        "spec": {"request": request, "signerName": signer, "usages": usages},
    }


def conditions(obj: dict) -> dict[str, dict]:
    return {c["type"]: c for c in obj.get("status", {}).get("conditions", [])}


def check_csr(k: Kubectl, workdir: Path) -> str:
    node_subject = f"/O=system:nodes/CN=system:node:{NODE_NAME}"
    serving_usages = ["digital signature", "server auth"]
    out = {}

    # 1. A kubelet-serving request is never auto-approved; once an admin
    #    approves it, the signer issues the certificate.
    req = make_csr(workdir, "serving", node_subject, f"DNS:{NODE_NAME},IP:10.0.0.5")
    res = k.create(csr_doc("gate-serving", req, "kubernetes.io/kubelet-serving", serving_usages))
    expect(res.returncode == 0, f"create kubelet-serving CSR: {res.stderr.strip()}")
    time.sleep(3.0)
    obj = k.json("get", "csr", "gate-serving")
    expect(not conditions(obj) and not obj.get("status", {}).get("certificate"), f"serving CSR auto-approved: {obj.get('status')}")
    k.ok("certificate", "approve", "gate-serving")

    def issued() -> str | None:
        return k.json("get", "csr", "gate-serving").get("status", {}).get("certificate")

    cert_b64 = until("the approved kubelet-serving CSR is signed", 30, issued)
    cert = workdir / "serving.crt"
    cert.write_bytes(base64.b64decode(cert_b64))
    text = subprocess.run(
        ["openssl", "x509", "-in", str(cert), "-noout", "-subject", "-ext", "subjectAltName,extendedKeyUsage"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    expect(f"system:node:{NODE_NAME}" in text, f"issued subject: {text}")
    expect(f"DNS:{NODE_NAME}" in text and "10.0.0.5" in text, f"issued SANs: {text}")
    expect("TLS Web Server Authentication" in text, f"issued EKU: {text}")
    approved = conditions(k.json("get", "csr", "gate-serving")).get("Approved", {})
    expect(approved.get("status") == "True", f"Approved condition: {approved}")
    out["approved_and_signed"] = "gate-serving"
    # Informational: upstream prints NAME AGE SIGNERNAME REQUESTOR
    # REQUESTEDDURATION CONDITION; recorded, not asserted (the CSR table
    # printer is not part of this node).
    out["kubectl_get_csr_columns"] = k.ok("get", "csr", "gate-serving").splitlines()[0].split()

    # 2. An approved serving request the signer must refuse (no SANs): it is
    #    marked Failed and never gets a certificate.
    req = make_csr(workdir, "nosan", node_subject, None)
    res = k.create(csr_doc("gate-serving-nosan", req, "kubernetes.io/kubelet-serving", serving_usages))
    expect(res.returncode == 0, f"create SAN-less serving CSR: {res.stderr.strip()}")
    k.ok("certificate", "approve", "gate-serving-nosan")
    obj = until(
        "the SAN-less serving CSR is marked Failed",
        30,
        lambda: (lambda o: o if "Failed" in conditions(o) else None)(k.json("get", "csr", "gate-serving-nosan")),
    )
    expect(not obj["status"].get("certificate"), "a SAN-less serving CSR was signed")
    out["signer_refused"] = conditions(obj)["Failed"].get("reason")

    # 3. A kubelet client request whose requester is not the node (or a
    #    bootstrap token): the approver must leave it alone.
    req = make_csr(workdir, "client", node_subject, None)
    res = k.create(
        csr_doc(
            "gate-client",
            req,
            "kubernetes.io/kube-apiserver-client-kubelet",
            ["digital signature", "client auth"],
        )
    )
    expect(res.returncode == 0, f"create kubelet client CSR: {res.stderr.strip()}")
    time.sleep(8.0)
    obj = k.json("get", "csr", "gate-client")
    expect(not conditions(obj), f"approver touched an admin-requested kubelet client CSR: {conditions(obj)}")
    expect(not obj.get("status", {}).get("certificate"), "an unapproved CSR was signed")
    out["approver_refused"] = "gate-client"

    # 4. `system:masters` through the apiserver client signer is refused at
    #    admission (CertificateSubjectRestriction).
    req = make_csr(workdir, "masters", "/O=system:masters/CN=mallory", None)
    res = k.create(csr_doc("gate-masters", req, "kubernetes.io/kube-apiserver-client", ["client auth"]))
    expect(res.returncode != 0, "a system:masters kube-apiserver-client CSR was admitted")
    expect("system:masters" in res.stderr and "not allowed" in res.stderr, f"unexpected refusal: {res.stderr.strip()}")
    out["admission_refused"] = res.stderr.strip().splitlines()[-1]
    return json.dumps(out)


# -------------------------------------------------------- PVC protection


def check_pvc_protection(k: Kubectl) -> str:
    k.apply(
        {
            "apiVersion": "v1",
            "kind": "PersistentVolumeClaim",
            "metadata": {"name": "gate-data", "namespace": NS},
            "spec": {
                "accessModes": ["ReadWriteOnce"],
                "storageClassName": "gate-none",
                "resources": {"requests": {"storage": "1Gi"}},
            },
        }
    )
    pvc = k.json("get", "pvc", "gate-data", "-n", NS)
    expect(
        "kubernetes.io/pvc-protection" in pvc["metadata"].get("finalizers", []),
        f"no pvc-protection finalizer: {pvc['metadata'].get('finalizers')}",
    )
    node = k.json("get", "nodes")["items"][0]["metadata"]["name"]
    k.apply(
        {
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {"name": "gate-user", "namespace": NS},
            "spec": {
                "nodeName": node,
                "containers": [
                    {
                        "name": "c",
                        "image": "busybox:1.36",
                        "command": ["sleep", "3600"],
                        "volumeMounts": [{"name": "data", "mountPath": "/data"}],
                    }
                ],
                "volumes": [{"name": "data", "persistentVolumeClaim": {"claimName": "gate-data"}}],
            },
        }
    )
    k.ok("delete", "pvc", "gate-data", "-n", NS, "--wait=false")
    # Long enough for several protection-controller syncs.
    time.sleep(6.0)
    pvc = k.get_or_none("pvc", "gate-data", "-n", NS)
    expect(pvc is not None, "a PVC in use was deleted")
    expect("deletionTimestamp" in pvc["metadata"], "the PVC has no deletionTimestamp")
    expect("kubernetes.io/pvc-protection" in pvc["metadata"].get("finalizers", []), "the finalizer was removed while in use")
    expect("Terminating" in k.ok("get", "pvc", "gate-data", "-n", NS), "kubectl does not show the PVC as Terminating")
    k.ok("delete", "pod", "gate-user", "-n", NS, "--grace-period=0", "--force")
    until("the PVC is released once its pod is gone", 40, lambda: k.get_or_none("pvc", "gate-data", "-n", NS) is None)
    return "survived delete while used by pod gate-user; removed after the pod was deleted"


# --------------------------------------------------------- ResourceQuota


def check_resourcequota(k: Kubectl) -> str:
    ns = "gate-quota"
    k.ok("create", "namespace", ns)
    until("the namespace has its default ServiceAccount", 30, lambda: k.get_or_none("serviceaccount", "default", "-n", ns))
    k.ok("create", "quota", "team", "-n", ns, "--hard=pods=10,requests.cpu=4,configmaps=20,count/replicasets.apps=5")

    def used() -> dict | None:
        rq = k.json("get", "resourcequota", "team", "-n", ns)
        status = rq.get("status", {})
        if status.get("hard") != rq["spec"]["hard"] or set(status.get("used", {})) != set(rq["spec"]["hard"]):
            return None
        return status["used"]

    first = until("the quota gets status.hard and status.used", 30, used)
    expect(
        (first["pods"], first["requests.cpu"], first["count/replicasets.apps"]) == ("0", "0", "0"),
        f"usage of an empty namespace: {first}",
    )
    base = int(first["configmaps"])
    k.ok("create", "configmap", "counted", "-n", ns, "--from-literal=k=v")
    k.apply(
        {
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {"name": "counted", "namespace": ns},
            "spec": {
                "containers": [
                    {
                        "name": "c",
                        "image": "busybox:1.36",
                        "command": ["sleep", "3600"],
                        "resources": {"requests": {"cpu": "500m"}},
                    }
                ]
            },
        }
    )
    k.ok("create", "deployment", "counted", "-n", ns, "--image=busybox:1.36", "--replicas=1")
    want = {"pods": "2", "requests.cpu": "500m", "configmaps": str(base + 1), "count/replicasets.apps": "1"}
    until(f"status.used becomes {want}", 60, lambda: used() == want)
    described = k.ok("describe", "resourcequota", "team", "-n", ns)
    expect("requests.cpu" in described and "500m" in described, f"kubectl describe quota: {described!r}")
    k.ok("delete", "configmap", "counted", "-n", ns)
    k.ok("delete", "pod", "counted", "-n", ns, "--grace-period=0", "--force")
    want = {**want, "pods": "1", "requests.cpu": "0", "configmaps": str(base)}
    until(f"deletes replenish the quota to {want}", 60, lambda: used() == want)
    return json.dumps({"after_creates": {"pods": "2", "requests.cpu": "500m", "count/replicasets.apps": "1"}, "after_deletes": want})


# ------------------------------------------------------------------- HPA


def check_hpa_surface(k: Kubectl) -> str:
    k.apply(
        {
            "apiVersion": "apps/v1",
            "kind": "Deployment",
            "metadata": {"name": "gate-web", "namespace": NS},
            "spec": {
                "replicas": 1,
                "selector": {"matchLabels": {"app": "gate-web"}},
                "template": {
                    "metadata": {"labels": {"app": "gate-web"}},
                    "spec": {
                        "containers": [
                            {
                                "name": "c",
                                "image": "busybox:1.36",
                                "command": ["sleep", "3600"],
                                "resources": {"requests": {"cpu": "100m"}},
                            }
                        ]
                    },
                },
            },
        }
    )
    k.ok("autoscale", "deployment", "gate-web", "-n", NS, "--cpu-percent=50", "--min=1", "--max=4")
    hpa = until(
        "the HPA controller records its conditions",
        40,
        lambda: (lambda o: o if "AbleToScale" in conditions(o) else None)(
            k.json("get", "horizontalpodautoscalers.v2.autoscaling", "gate-web", "-n", NS)
        ),
    )
    conds = conditions(hpa)
    expect(conds["AbleToScale"]["status"] == "True", f"AbleToScale: {conds['AbleToScale']}")
    v1 = k.json("get", "horizontalpodautoscalers.v1.autoscaling", "gate-web", "-n", NS)
    expect(v1["apiVersion"] == "autoscaling/v1", f"v1 read: {v1.get('apiVersion')}")
    expect(v1["spec"].get("targetCPUUtilizationPercentage") == 50, f"v1 spec: {v1['spec']}")
    table = k.ok("get", "hpa", "-n", NS)
    expect("TARGETS" in table and "Deployment/gate-web" in table, f"kubectl get hpa table: {table!r}")
    return json.dumps({k_: {"status": v["status"], "reason": v.get("reason")} for k_, v in conds.items()})


def check_hpa_scaling(k: Kubectl) -> str:
    versions = k.ok("api-versions").split()
    if "metrics.k8s.io/v1beta1" not in versions:
        hpa = k.json("get", "horizontalpodautoscalers.v2.autoscaling", "gate-web", "-n", NS)
        active = conditions(hpa).get("ScalingActive", {})
        raise Blocked(
            "the shipped binary serves neither metrics.k8s.io nor the aggregation layer, so no resource or "
            "external metric reaches the HPA controller "
            f"(ScalingActive={active.get('status')} reason={active.get('reason')}); scaling on both metric kinds "
            "is covered by the rustkube-server-single suite test "
            "rest_hpa_scales_a_deployment_on_resource_and_external_metrics with an injected metrics transport"
        )
    raise Blocked("metrics.k8s.io is served, but this gate has no metrics feed or external-metrics APIService yet")


# ------------------------------------------------------------------ main


def start_server(binary: Path, workdir: Path) -> tuple[subprocess.Popen[bytes], Path]:
    data_dir = workdir / "data"
    data_dir.mkdir()
    kubeconfig = workdir / "admin.kubeconfig"
    cmd = [
        str(binary),
        "server",
        "--single-node",
        "--fake-runtime",
        "--ephemeral",
        "--no-proxy",
        "--data-dir",
        str(data_dir),
        "--bind-addr",
        f"127.0.0.1:{free_port()}",
        "--metrics-bind-addr",
        f"127.0.0.1:{free_port()}",
        "--node-name",
        NODE_NAME,
        "--kubeconfig",
        str(kubeconfig),
    ]
    log = open(workdir / "server.log", "wb")
    proc = subprocess.Popen(cmd, stdout=log, stderr=subprocess.STDOUT)
    return proc, kubeconfig


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--bin", type=Path, default=REPO_ROOT / "target" / "release" / "rustkube-server-single")
    p.add_argument("--kubectl", type=Path, default=None, help="kubectl v1.37 binary (default: the pinned skew-harness one)")
    p.add_argument("--report", type=Path, default=None)
    p.add_argument("--keep-workdir", action="store_true")
    p.add_argument("--only", default="", help="comma-separated check names to run (default: all)")
    args = p.parse_args(argv)

    if not args.bin.is_file():
        print(f"ERROR: {args.bin} not found; build it with `cargo build --release -p rustkube-server-single`", file=sys.stderr)
        return 1
    kubectl_bin = args.kubectl
    if kubectl_bin is None:
        sys.path.insert(0, str(SKEW_DIR))
        from skewharness import install as skew_install  # noqa: E402

        kubectl_bin = skew_install.resolve(skew_install.default_cache_dir(), "kubectl", "1.37")

    workdir = Path(tempfile.mkdtemp(prefix="rk-controllers-rest-"))
    report: dict = {"gate": "test-controllers-rest", "binary": str(args.bin), "checks": []}
    proc, kubeconfig = start_server(args.bin, workdir)
    try:
        k = Kubectl(kubectl_bin, kubeconfig, workdir)

        def ready() -> bool:
            if proc.poll() is not None:
                raise SystemExit(f"server exited early ({proc.returncode}); see {workdir / 'server.log'}")
            return kubeconfig.is_file() and k.run("get", "--raw", "/readyz").stdout.strip() == "ok"

        until("the server is ready", 120, ready)
        until("the node is registered", 60, lambda: k.json("get", "nodes")["items"])
        report["kubectl"] = json.loads(k.ok("version", "-o", "json"))
        expect(
            report["kubectl"]["clientVersion"]["minor"].startswith("37"),
            f"kubectl is not v1.37: {report['kubectl']['clientVersion']}",
        )
        resources = k.ok("api-resources", "-o", "name").split()
        versions = k.ok("api-versions").split()
        checks = [
            (
                "discovery",
                lambda: (
                    expect(
                        {
                            "cronjobs.batch",
                            "jobs.batch",
                            "horizontalpodautoscalers.autoscaling",
                            "certificatesigningrequests.certificates.k8s.io",
                            "persistentvolumeclaims",
                            "resourcequotas",
                        }
                        <= set(resources),
                        f"api-resources: {resources}",
                    ),
                    expect(
                        {"batch/v1", "autoscaling/v2", "autoscaling/v1", "certificates.k8s.io/v1"} <= set(versions),
                        f"api-versions: {versions}",
                    ),
                    "batch/v1 jobs+cronjobs, autoscaling/v2+v1, certificates.k8s.io/v1",
                )[-1],
            ),
            ("pvc-in-use-survives-delete", lambda: check_pvc_protection(k)),
            ("csr-kubelet-serving", lambda: check_csr(k, workdir)),
            ("hpa-api-and-conditions", lambda: check_hpa_surface(k)),
            ("hpa-scales-on-resource-and-external-metrics", lambda: check_hpa_scaling(k)),
            ("resourcequota-usage", lambda: check_resourcequota(k)),
            ("cronjob-concurrency-policies", lambda: check_cronjobs(k)),
        ]
        only = {n for n in args.only.split(",") if n}
        unknown = only - {name for name, _ in checks}
        if unknown:
            raise SystemExit(f"unknown --only check(s): {sorted(unknown)}")
        report["scope"] = sorted(only) if only else "all"
        for name, fn in checks:
            if only and name not in only:
                continue
            started = time.monotonic()
            try:
                entry = {"name": name, "status": "pass", "detail": fn()}
            except Blocked as e:
                entry = {"name": name, "status": "blocked", "detail": str(e)}
            except (CheckFailed, subprocess.SubprocessError, KeyError, IndexError, ValueError) as e:
                entry = {"name": name, "status": "fail", "detail": f"{type(e).__name__}: {e}"}
            entry["seconds"] = round(time.monotonic() - started, 1)
            report["checks"].append(entry)
            print(f"[{entry['status']:>7}] {name}: {entry['detail']}", flush=True)
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=20)
        except subprocess.TimeoutExpired:
            proc.kill()
        statuses = {c["status"] for c in report["checks"]}
        report["result"] = "fail" if "fail" in statuses or not statuses else "incomplete" if "blocked" in statuses else "pass"
        text = json.dumps(report, indent=2)
        if args.report:
            args.report.write_text(text + "\n")
        print(text)
        if args.keep_workdir or report["result"] == "fail":
            print(f"workdir kept: {workdir}", file=sys.stderr)
        else:
            shutil.rmtree(workdir, ignore_errors=True)
    return {"pass": 0, "fail": 1, "incomplete": 2}[report["result"]]


if __name__ == "__main__":
    sys.exit(main())
