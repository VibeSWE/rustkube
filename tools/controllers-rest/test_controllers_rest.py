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
import datetime
import http.server
import ipaddress
import json
import os
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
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


def make_csr(workdir: Path, name: str, subject: str, san: str | None, rsa: bool = False) -> tuple[str, Path]:
    key = workdir / f"{name}.key"
    csr = workdir / f"{name}.csr"
    if rsa:
        subprocess.run(
            ["openssl", "genrsa", "-out", str(key), "2048"],
            check=True,
            capture_output=True,
        )
    else:
        subprocess.run(
            ["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(key)],
            check=True,
            capture_output=True,
        )
    cmd = ["openssl", "req", "-new", "-sha256", "-key", str(key), "-subj", subject, "-out", str(csr)]
    if san:
        cmd += ["-addext", f"subjectAltName={san}"]
    subprocess.run(cmd, check=True, capture_output=True)
    return base64.b64encode(csr.read_bytes()).decode(), csr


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

    # Extract cluster root CA from kube-root-ca.crt ConfigMap for trust-chain verification.
    root_cm = until(
        "kube-root-ca.crt ConfigMap is published",
        30,
        lambda: k.get_or_none("configmap", "kube-root-ca.crt", "-n", NS),
    )
    ca_crt = workdir / "cluster-ca.crt"
    ca_crt.write_text(root_cm["data"]["ca.crt"])

    # 1. A kubelet-serving request (P-256) is never auto-approved; once an admin
    #    approves it, the signer issues the certificate.
    req, _ = make_csr(workdir, "serving", node_subject, f"DNS:{NODE_NAME},IP:10.0.0.5")
    res = k.create(csr_doc("gate-serving", req, "kubernetes.io/kubelet-serving", serving_usages))
    expect(res.returncode == 0, f"create kubelet-serving CSR: {res.stderr.strip()}")
    time.sleep(3.0)
    obj = k.json("get", "csr", "gate-serving")
    expect(not conditions(obj) and not obj.get("status", {}).get("certificate"), f"serving CSR auto-approved: {obj.get('status')}")
    k.ok("certificate", "approve", "gate-serving")

    def issued(name: str) -> str | None:
        return k.json("get", "csr", name).get("status", {}).get("certificate")

    cert_b64 = until("the approved kubelet-serving CSR is signed", 30, lambda: issued("gate-serving"))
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
    out["kubectl_get_csr_columns"] = k.ok("get", "csr", "gate-serving").splitlines()[0].split()

    # 1b. RSA/SHA-256 kubelet-serving CSR: approved -> signed with matching RSA
    #     public key and valid cluster-CA trust chain.
    rsa_req, rsa_csr_path = make_csr(
        workdir, "serving-rsa", node_subject, f"DNS:{NODE_NAME},IP:10.0.0.6", rsa=True
    )
    res = k.create(csr_doc("gate-serving-rsa", rsa_req, "kubernetes.io/kubelet-serving", serving_usages))
    expect(res.returncode == 0, f"create RSA kubelet-serving CSR: {res.stderr.strip()}")
    k.ok("certificate", "approve", "gate-serving-rsa")
    rsa_cert_b64 = until("the approved RSA kubelet-serving CSR is signed", 30, lambda: issued("gate-serving-rsa"))
    rsa_cert = workdir / "serving-rsa.crt"
    rsa_cert.write_bytes(base64.b64decode(rsa_cert_b64))
    csr_pub = subprocess.run(
        ["openssl", "req", "-in", str(rsa_csr_path), "-noout", "-pubkey"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    cert_pub = subprocess.run(
        ["openssl", "x509", "-in", str(rsa_cert), "-noout", "-pubkey"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    expect(cert_pub == csr_pub, "issued RSA serving cert public key does not match CSR public key")
    verify = subprocess.run(
        ["openssl", "verify", "-CAfile", str(ca_crt), str(rsa_cert)],
        capture_output=True,
        text=True,
        check=False,
    )
    expect(verify.returncode == 0, f"RSA serving cert trust-chain verify failed: {verify.stderr.strip()} {verify.stdout.strip()}")
    rsa_text = subprocess.run(
        ["openssl", "x509", "-in", str(rsa_cert), "-noout", "-text"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    expect("rsaEncryption" in rsa_text and "10.0.0.6" in rsa_text, f"RSA cert details: {rsa_text[:400]}")
    out["rsa_serving_signed"] = "gate-serving-rsa"

    # 2. An approved serving request the signer must refuse (no SANs): it is
    #    marked Failed and never gets a certificate.
    req, _ = make_csr(workdir, "nosan", node_subject, None)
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

    # 3. Kubelet-client auto-approval via SubjectAccessReview: gate BOTH an
    #    allowed requester (granted `certificatesigningrequests/nodeclient`) and
    #    a denied requester (granted only `create certificatesigningrequests`).
    k.apply({"apiVersion": "v1", "kind": "ServiceAccount", "metadata": {"name": "gate-sar-allowed", "namespace": NS}})
    k.apply({"apiVersion": "v1", "kind": "ServiceAccount", "metadata": {"name": "gate-sar-denied", "namespace": NS}})
    k.apply(
        {
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "ClusterRole",
            "metadata": {"name": "gate-csr-creator"},
            "rules": [
                {
                    "apiGroups": ["certificates.k8s.io"],
                    "resources": ["certificatesigningrequests"],
                    "verbs": ["create", "get"],
                }
            ],
        }
    )
    k.apply(
        {
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "ClusterRoleBinding",
            "metadata": {"name": "gate-csr-creator"},
            "roleRef": {
                "apiGroup": "rbac.authorization.k8s.io",
                "kind": "ClusterRole",
                "name": "gate-csr-creator",
            },
            "subjects": [
                {"kind": "ServiceAccount", "name": "gate-sar-allowed", "namespace": NS},
                {"kind": "ServiceAccount", "name": "gate-sar-denied", "namespace": NS},
            ],
        }
    )
    k.apply(
        {
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "ClusterRoleBinding",
            "metadata": {"name": "gate-sar-allow-nodeclient"},
            "roleRef": {
                "apiGroup": "rbac.authorization.k8s.io",
                "kind": "ClusterRole",
                "name": "system:certificates.k8s.io:certificatesigningrequests:nodeclient",
            },
            "subjects": [{"kind": "ServiceAccount", "name": "gate-sar-allowed", "namespace": NS}],
        }
    )
    allowed_tok = k.ok("create", "token", "gate-sar-allowed", "-n", NS).strip()
    denied_tok = k.ok("create", "token", "gate-sar-denied", "-n", NS).strip()
    server_url = k.ok("config", "view", "--raw", "-o", "jsonpath={.clusters[0].cluster.server}").strip()

    def sa_kubectl(name: str, token: str) -> Kubectl:
        kc = workdir / f"{name}.kubeconfig"
        kc.write_text(
            json.dumps(
                {
                    "apiVersion": "v1",
                    "kind": "Config",
                    "clusters": [
                        {
                            "name": "rk",
                            "cluster": {
                                "server": server_url,
                                "certificate-authority": str(ca_crt),
                            },
                        }
                    ],
                    "contexts": [{"name": "ctx", "context": {"cluster": "rk", "user": name}}],
                    "current-context": "ctx",
                    "users": [{"name": name, "user": {"token": token}}],
                }
            )
        )
        return Kubectl(k.binary, kc, workdir)

    k_allowed = sa_kubectl("gate-sar-allowed", allowed_tok)
    k_denied = sa_kubectl("gate-sar-denied", denied_tok)
    client_usages = ["digital signature", "client auth"]
    req_ok, _ = make_csr(workdir, "client-ok", "/O=system:nodes/CN=system:node:gate-sar-worker-ok", None)
    req_no, _ = make_csr(workdir, "client-no", "/O=system:nodes/CN=system:node:gate-sar-worker-no", None)

    until(
        "SAR-allowed SA can submit kubelet-client CSR",
        20,
        lambda: k_allowed.create(
            csr_doc(
                "gate-client-sar-allowed",
                req_ok,
                "kubernetes.io/kube-apiserver-client-kubelet",
                client_usages,
            )
        ).returncode
        == 0,
    )
    res_denied = k_denied.create(
        csr_doc(
            "gate-client-sar-denied",
            req_no,
            "kubernetes.io/kube-apiserver-client-kubelet",
            client_usages,
        )
    )
    expect(res_denied.returncode == 0, f"create denied kubelet client CSR: {res_denied.stderr.strip()}")
    until("SAR-allowed kubelet client CSR is auto-approved and issued", 30, lambda: issued("gate-client-sar-allowed"))
    ok_obj = k.json("get", "csr", "gate-client-sar-allowed")
    expect(
        ok_obj["spec"].get("username") == f"system:serviceaccount:{NS}:gate-sar-allowed",
        f"unexpected allowed CSR username: {ok_obj['spec'].get('username')}",
    )
    expect(
        conditions(ok_obj).get("Approved", {}).get("reason") == "AutoApproved",
        f"expected AutoApproved condition: {ok_obj.get('status')}",
    )
    time.sleep(5.0)
    denied_obj = k.json("get", "csr", "gate-client-sar-denied")
    expect(
        denied_obj["spec"].get("username") == f"system:serviceaccount:{NS}:gate-sar-denied",
        f"unexpected denied CSR username: {denied_obj['spec'].get('username')}",
    )
    expect(not conditions(denied_obj), f"approver touched SAR-denied kubelet client CSR: {conditions(denied_obj)}")
    expect(not denied_obj.get("status", {}).get("certificate"), "SAR-denied CSR was signed")
    out["sar_allowed"] = "gate-client-sar-allowed"
    out["sar_denied"] = "gate-client-sar-denied"

    # 4. `system:masters` through the apiserver client signer is refused at
    #    admission (CertificateSubjectRestriction).
    req, _ = make_csr(workdir, "masters", "/O=system:masters/CN=mallory", None)
    res = k.create(csr_doc("gate-masters", req, "kubernetes.io/kube-apiserver-client", ["client auth"]))
    expect(res.returncode != 0, "a system:masters kube-apiserver-client CSR was admitted")
    expect("system:masters" in res.stderr and "not allowed" in res.stderr, f"unexpected refusal: {res.stderr.strip()}")
    out["admission_refused"] = res.stderr.strip().splitlines()[-1]
    return json.dumps(out)


# -------------------------------------------------------- PVC protection


def check_pvc_protection(k: Kubectl) -> str:
    node = k.json("get", "nodes")["items"][0]["metadata"]["name"]

    def make_pvc(name: str, owner: dict | None = None) -> None:
        meta: dict = {"name": name, "namespace": NS}
        if owner is not None:
            meta["ownerReferences"] = [owner]
        k.apply(
            {
                "apiVersion": "v1",
                "kind": "PersistentVolumeClaim",
                "metadata": meta,
                "spec": {
                    "accessModes": ["ReadWriteOnce"],
                    "storageClassName": "gate-none",
                    "resources": {"requests": {"storage": "1Gi"}},
                },
            }
        )

    # 1. Scheduled running Pod protects direct PVC until deleted.
    make_pvc("gate-data")
    pvc = k.json("get", "pvc", "gate-data", "-n", NS)
    expect(
        "kubernetes.io/pvc-protection" in pvc["metadata"].get("finalizers", []),
        f"no pvc-protection finalizer: {pvc['metadata'].get('finalizers')}",
    )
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
    time.sleep(4.0)
    pvc = k.get_or_none("pvc", "gate-data", "-n", NS)
    expect(pvc is not None and "deletionTimestamp" in pvc["metadata"], "a running-pod PVC was deleted early")
    expect("Terminating" in k.ok("get", "pvc", "gate-data", "-n", NS), "kubectl does not show PVC as Terminating")
    k.ok("delete", "pod", "gate-user", "-n", NS, "--grace-period=0", "--force")
    until("running-pod PVC is released once pod is gone", 40, lambda: k.get_or_none("pvc", "gate-data", "-n", NS) is None)

    # 2. Scheduled terminal (Succeeded) Pod STILL protects direct PVC until deleted.
    make_pvc("gate-term-data")
    k.apply(
        {
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {"name": "gate-term-user", "namespace": NS},
            "spec": {
                "nodeName": node,
                "restartPolicy": "Never",
                "containers": [
                    {
                        "name": "c",
                        "image": "busybox:1.36",
                        "command": ["true"],
                        "volumeMounts": [{"name": "data", "mountPath": "/data"}],
                    }
                ],
                "volumes": [{"name": "data", "persistentVolumeClaim": {"claimName": "gate-term-data"}}],
            },
        }
    )
    k.ok(
        "patch",
        "pod",
        "gate-term-user",
        "-n",
        NS,
        "--subresource=status",
        "--type=merge",
        "-p",
        json.dumps({"status": {"phase": "Succeeded"}}),
    )
    k.ok("delete", "pvc", "gate-term-data", "-n", NS, "--wait=false")
    time.sleep(4.0)
    pvc_term = k.get_or_none("pvc", "gate-term-data", "-n", NS)
    expect(
        pvc_term is not None and "deletionTimestamp" in pvc_term["metadata"],
        "scheduled terminal (Succeeded) pod lost direct PVC protection",
    )
    k.ok("delete", "pod", "gate-term-user", "-n", NS, "--grace-period=0", "--force")
    until(
        "terminal-pod PVC is released once pod is deleted",
        40,
        lambda: k.get_or_none("pvc", "gate-term-data", "-n", NS) is None,
    )

    # 3. Unscheduled Pending Pod does NOT hold a terminating PVC.
    make_pvc("gate-unsched-data")
    k.apply(
        {
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {"name": "gate-unsched-user", "namespace": NS},
            "spec": {
                "nodeSelector": {"rustkube.io/unschedulable-gate": "yes"},
                "containers": [
                    {
                        "name": "c",
                        "image": "busybox:1.36",
                        "command": ["sleep", "3600"],
                        "volumeMounts": [{"name": "data", "mountPath": "/data"}],
                    }
                ],
                "volumes": [{"name": "data", "persistentVolumeClaim": {"claimName": "gate-unsched-data"}}],
            },
        }
    )
    unsched_pod = k.json("get", "pod", "gate-unsched-user", "-n", NS)
    expect(not unsched_pod["spec"].get("nodeName"), f"expected unscheduled pod, got nodeName={unsched_pod['spec'].get('nodeName')}")
    k.ok("delete", "pvc", "gate-unsched-data", "-n", NS, "--wait=false")
    until(
        "unscheduled Pending pod releases terminating PVC",
        30,
        lambda: k.get_or_none("pvc", "gate-unsched-data", "-n", NS) is None,
    )
    k.ok("delete", "pod", "gate-unsched-user", "-n", NS, "--grace-period=0", "--force")

    # 4. Generic ephemeral volume: scheduled pod holding owned ephemeral PVC protects
    #    it while active, and releases it once shut down (deletionTimestamp + grace=0)
    #    even if a finalizer keeps the Pod object around.
    k.apply(
        {
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {
                "name": "gate-eph-user",
                "namespace": NS,
                "finalizers": ["gate.rustkube.io/hold"],
            },
            "spec": {
                "nodeName": node,
                "containers": [
                    {
                        "name": "c",
                        "image": "busybox:1.36",
                        "command": ["sleep", "3600"],
                        "volumeMounts": [{"name": "scratch", "mountPath": "/scratch"}],
                    }
                ],
                "volumes": [
                    {
                        "name": "scratch",
                        "ephemeral": {
                            "volumeClaimTemplate": {
                                "spec": {
                                    "accessModes": ["ReadWriteOnce"],
                                    "storageClassName": "gate-none",
                                    "resources": {"requests": {"storage": "1Gi"}},
                                }
                            }
                        },
                    }
                ],
            },
        }
    )
    eph_pod = k.json("get", "pod", "gate-eph-user", "-n", NS)
    make_pvc(
        "gate-eph-user-scratch",
        owner={
            "apiVersion": "v1",
            "kind": "Pod",
            "name": "gate-eph-user",
            "uid": eph_pod["metadata"]["uid"],
            "controller": True,
            "blockOwnerDeletion": True,
        },
    )
    k.ok("delete", "pvc", "gate-eph-user-scratch", "-n", NS, "--wait=false")
    time.sleep(4.0)
    expect(
        k.get_or_none("pvc", "gate-eph-user-scratch", "-n", NS) is not None,
        "active generic ephemeral PVC was deleted early",
    )
    # Force-delete (grace=0) shuts the pod down while its finalizer keeps the Pod object.
    k.ok("delete", "pod", "gate-eph-user", "-n", NS, "--grace-period=0", "--wait=false")
    until(
        "shut-down pod (deletionTimestamp + grace=0) releases generic ephemeral PVC despite pod finalizer",
        30,
        lambda: k.get_or_none("pvc", "gate-eph-user-scratch", "-n", NS) is None,
    )
    k.ok(
        "patch",
        "pod",
        "gate-eph-user",
        "-n",
        NS,
        "--type=merge",
        "-p",
        json.dumps({"metadata": {"finalizers": None}}),
    )
    return "running, scheduled-terminal, unscheduled-Pending, and generic-ephemeral shutdown predicates verified"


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
    # A `requests.cpu` quota makes quota admission reject any pod without a
    # cpu request (upstream `must specify requests.cpu`), so the Deployment's
    # ReplicaSet pod carries one too.
    k.apply(
        {
            "apiVersion": "apps/v1",
            "kind": "Deployment",
            "metadata": {"name": "counted", "namespace": ns},
            "spec": {
                "replicas": 1,
                "selector": {"matchLabels": {"app": "counted"}},
                "template": {
                    "metadata": {"labels": {"app": "counted"}},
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
    want = {"pods": "2", "requests.cpu": "600m", "configmaps": str(base + 1), "count/replicasets.apps": "1"}
    until(f"status.used becomes {want}", 60, lambda: used() == want)
    described = k.ok("describe", "resourcequota", "team", "-n", ns)
    expect("requests.cpu" in described and "600m" in described, f"kubectl describe quota: {described!r}")
    k.ok("delete", "configmap", "counted", "-n", ns)
    k.ok("delete", "pod", "counted", "-n", ns, "--grace-period=0", "--force")
    want = {**want, "pods": "1", "requests.cpu": "100m", "configmaps": str(base)}
    until(f"deletes replenish the quota to {want}", 60, lambda: used() == want)
    return json.dumps({"after_creates": {"pods": "2", "requests.cpu": "600m", "count/replicasets.apps": "1"}, "after_deletes": want})


# ------------------------------------------------------------------- HPA


def ensure_gate_web_deployment(k: Kubectl) -> None:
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


def check_hpa_surface(k: Kubectl) -> str:
    ensure_gate_web_deployment(k)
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


def discover_dialable_ip() -> str:
    def usable(addr: str) -> bool:
        try:
            ip = ipaddress.ip_address(addr)
        except ValueError:
            return False
        return (
            ip.version == 4
            and not (ip.is_unspecified or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved)
        )

    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("192.0.2.1", 80))
            cand = s.getsockname()[0]
            if usable(cand):
                return cand
    except OSError:
        pass
    res = subprocess.run(["ip", "-4", "-o", "addr", "show", "scope", "global"], capture_output=True, text=True, check=False)
    for line in res.stdout.splitlines():
        parts = line.split()
        if "inet" in parts:
            cand = parts[parts.index("inet") + 1].split("/")[0]
            if usable(cand):
                return cand
    raise CheckFailed("could not find a non-loopback dialable IPv4 address for the metrics APIService")


def make_extension_tls(workdir: Path, host_ip: str, svc_name: str, svc_ns: str) -> tuple[Path, Path, Path]:
    ca_key = workdir / "ext-ca.key"
    ca_crt = workdir / "ext-ca.crt"
    srv_key = workdir / "ext-srv.key"
    srv_csr = workdir / "ext-srv.csr"
    srv_crt = workdir / "ext-srv.crt"
    ext_cfg = workdir / "ext-srv.cnf"
    ext_cfg.write_text(
        "\n".join(
            [
                "basicConstraints=CA:FALSE",
                "keyUsage=digitalSignature,keyEncipherment",
                "extendedKeyUsage=serverAuth",
                f"subjectAltName=DNS:{svc_name}.{svc_ns}.svc,DNS:{svc_name}.{svc_ns}.svc.cluster.local,IP:{host_ip}",
            ]
        )
        + "\n"
    )
    subprocess.run(
        ["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(ca_key)],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-new",
            "-key",
            str(ca_key),
            "-subj",
            "/CN=metrics-ext-ca",
            "-days",
            "2",
            "-out",
            str(ca_crt),
        ],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        ["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(srv_key)],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        [
            "openssl",
            "req",
            "-new",
            "-key",
            str(srv_key),
            "-subj",
            f"/CN={svc_name}.{svc_ns}.svc",
            "-out",
            str(srv_csr),
        ],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        [
            "openssl",
            "x509",
            "-req",
            "-in",
            str(srv_csr),
            "-CA",
            str(ca_crt),
            "-CAkey",
            str(ca_key),
            "-CAcreateserial",
            "-days",
            "2",
            "-extfile",
            str(ext_cfg),
            "-out",
            str(srv_crt),
        ],
        check=True,
        capture_output=True,
    )
    return ca_crt, srv_crt, srv_key


def start_metrics_extension_server(
    host_ip: str, srv_crt: Path, srv_key: Path, front_proxy_ca: Path, state: dict, lock: threading.Lock
) -> tuple[http.server.ThreadingHTTPServer, int]:
    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, _fmt: str, *_args: object) -> None:
            return

        def send_json(self, code: int, payload: dict) -> None:
            body = json.dumps(payload).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:
            parsed = urllib.parse.urlsplit(self.path)
            path = parsed.path.rstrip("/")
            query = urllib.parse.parse_qs(parsed.query)
            remote_user = self.headers.get("X-Remote-User", "")
            with lock:
                state["requests"].append((path, query, remote_user))
                pods = list(state["pods"])
                cpu_milli = state["cpu_milli"]
                external_milli = state["external_milli"]
            # Current UTC timestamp with a 5s measurement window (after pod
            # readiness) — never a future timestamp.
            ts = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            if path == "/apis/metrics.k8s.io/v1beta1":
                self.send_json(
                    200,
                    {
                        "kind": "APIResourceList",
                        "apiVersion": "v1",
                        "groupVersion": "metrics.k8s.io/v1beta1",
                        "resources": [
                            {
                                "name": "nodes",
                                "singularName": "",
                                "namespaced": False,
                                "kind": "NodeMetrics",
                                "verbs": ["get", "list"],
                            },
                            {
                                "name": "pods",
                                "singularName": "",
                                "namespaced": True,
                                "kind": "PodMetrics",
                                "verbs": ["get", "list"],
                            },
                        ],
                    },
                )
            elif path == "/apis/external.metrics.k8s.io/v1beta1":
                self.send_json(
                    200,
                    {
                        "kind": "APIResourceList",
                        "apiVersion": "v1",
                        "groupVersion": "external.metrics.k8s.io/v1beta1",
                        "resources": [
                            {
                                "name": "*",
                                "singularName": "",
                                "namespaced": True,
                                "kind": "ExternalMetricValueList",
                                "verbs": ["get", "list"],
                            }
                        ],
                    },
                )
            elif path == f"/apis/metrics.k8s.io/v1beta1/namespaces/{NS}/pods":
                self.send_json(
                    200,
                    {
                        "kind": "PodMetricsList",
                        "apiVersion": "metrics.k8s.io/v1beta1",
                        "metadata": {},
                        "items": [
                            {
                                "metadata": {"name": name, "namespace": NS, "labels": {"app": "gate-web"}},
                                "timestamp": ts,
                                "window": "5s",
                                "containers": [{"name": "c", "usage": {"cpu": f"{cpu_milli}m", "memory": "16Mi"}}],
                            }
                            for name in pods
                        ],
                    },
                )
            elif path == f"/apis/external.metrics.k8s.io/v1beta1/namespaces/{NS}/queue-depth":
                self.send_json(
                    200,
                    {
                        "kind": "ExternalMetricValueList",
                        "apiVersion": "external.metrics.k8s.io/v1beta1",
                        "metadata": {},
                        "items": [
                            {
                                "metricName": "queue-depth",
                                "metricLabels": {"queue": "jobs"},
                                "timestamp": ts,
                                "value": f"{external_milli}m",
                            }
                        ],
                    },
                )
            else:
                self.send_json(
                    404,
                    {
                        "kind": "Status",
                        "apiVersion": "v1",
                        "status": "Failure",
                        "reason": "NotFound",
                        "code": 404,
                        "message": f"path {path!r} not found",
                    },
                )

    server = http.server.ThreadingHTTPServer((host_ip, 0), Handler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certfile=str(srv_crt), keyfile=str(srv_key))
    ctx.load_verify_locations(cafile=str(front_proxy_ca))
    ctx.verify_mode = ssl.CERT_REQUIRED
    server.socket = ctx.wrap_socket(server.socket, server_side=True)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, port


def ready_pods_for(k: Kubectl, label: str) -> list[str]:
    pods = k.json("get", "pods", "-n", NS, "-l", label)["items"]
    out = []
    for p in pods:
        if "deletionTimestamp" in p["metadata"]:
            continue
        if p.get("status", {}).get("phase") != "Running":
            continue
        conds = {c["type"]: c.get("status") for c in p.get("status", {}).get("conditions", [])}
        if conds.get("Ready") == "True":
            out.append(p["metadata"]["name"])
    return sorted(out)


def check_hpa_scaling(k: Kubectl, workdir: Path) -> str:
    ensure_gate_web_deployment(k)
    # 0. BEFORE installing any external APIService override, verify the shipped
    #    server's built-in `rk-metrics-api` provider (`v1beta1.metrics.k8s.io`
    #    Local) drives real CPU HPA scale-up and scale-down!
    local_svc = until(
        "built-in Local APIService v1beta1.metrics.k8s.io is Available=True",
        30,
        lambda: (
            lambda o: o
            if o
            and o.get("spec", {}).get("service") is None
            and conditions(o).get("Available", {}).get("status") == "True"
            else None
        )(k.get_or_none("apiservice", "v1beta1.metrics.k8s.io")),
    )
    expect(local_svc["spec"].get("service") is None, f"expected Local metrics APIService: {local_svc}")
    builtin_raw = json.loads(k.ok("get", "--raw", f"/apis/metrics.k8s.io/v1beta1/namespaces/{NS}/pods"))
    expect(builtin_raw.get("kind") == "PodMetricsList", f"built-in metrics.k8s.io reply: {builtin_raw}")

    until("gate-web has 1 Ready pod", 30, lambda: len(ready_pods_for(k, "app=gate-web")) == 1)

    hpa_base = {
        "apiVersion": "autoscaling/v2",
        "kind": "HorizontalPodAutoscaler",
        "metadata": {"name": "gate-web", "namespace": NS},
        "spec": {
            "scaleTargetRef": {"apiVersion": "apps/v1", "kind": "Deployment", "name": "gate-web"},
            "minReplicas": 1,
            "maxReplicas": 4,
            "behavior": {"scaleDown": {"stabilizationWindowSeconds": 0}},
            "metrics": [
                {
                    "type": "Resource",
                    "resource": {
                        "name": "cpu",
                        "target": {"type": "Utilization", "averageUtilization": 50},
                    },
                }
            ],
        },
    }

    def hpa_with_cpu_target(utilization: int) -> dict:
        metric = {"type": "Resource", "resource": {"name": "cpu", "target": {"type": "Utilization", "averageUtilization": utilization}}}
        return {**hpa_base, "spec": {**hpa_base["spec"], "metrics": [metric]}}

    def builtin_cpu_utilization() -> int | None:
        hpa = k.json("get", "horizontalpodautoscalers.v2.autoscaling", "gate-web", "-n", NS)
        cur = hpa.get("status", {}).get("currentMetrics") or [{}]
        return cur[0].get("resource", {}).get("current", {}).get("averageUtilization")

    # `--fake-runtime` has no containers: the built-in provider reports each
    # running container's usage as exactly its `resources.requests.cpu`
    # (`node_metrics::UsageMode::Fake`), so gate-web sits at 100% utilization.
    # Drive real Resource-metric scaling by moving the HPA target around that
    # fixed 100%: target 25% -> ceil(1 * 100/25) = 4; target 400% ->
    # ceil(4 * 100/400) = 1.
    k.apply(hpa_with_cpu_target(25))
    until(
        "built-in metrics.k8s.io scales Deployment up to 4 on CPU metric",
        60,
        lambda: k.json("get", "deployment", "gate-web", "-n", NS)["spec"].get("replicas") == 4,
        interval=1.0,
    )
    until(
        "HPA status records the built-in fake-runtime averageUtilization=100 (usage == requests)",
        30,
        lambda: builtin_cpu_utilization() == 100,
        interval=1.0,
    )
    until("4 Ready pods after built-in CPU scale-up", 45, lambda: len(ready_pods_for(k, "app=gate-web")) == 4, interval=1.0)
    k.apply(hpa_with_cpu_target(400))
    until(
        "built-in metrics.k8s.io scales Deployment down to 1 on CPU metric",
        60,
        lambda: k.json("get", "deployment", "gate-web", "-n", NS)["spec"].get("replicas") == 1,
        interval=1.0,
    )
    until("1 Ready pod after built-in CPU scale-down", 45, lambda: len(ready_pods_for(k, "app=gate-web")) == 1, interval=1.0)

    cm = until(
        "kube-system/extension-apiserver-authentication ConfigMap is published",
        30,
        lambda: k.get_or_none("configmap", "extension-apiserver-authentication", "-n", "kube-system"),
    )
    front_ca_pem = cm.get("data", {}).get("requestheader-client-ca-file", "")
    expect("BEGIN CERTIFICATE" in front_ca_pem, f"missing requestheader-client-ca-file: {list(cm.get('data', {}))}")
    front_ca = workdir / "front-proxy-ca.crt"
    front_ca.write_text(front_ca_pem)

    host_ip = discover_dialable_ip()
    svc_name = "metrics-ext"
    svc_ns = "kube-system"
    ext_ca, ext_crt, ext_key = make_extension_tls(workdir, host_ip, svc_name, svc_ns)
    ca_b64 = base64.b64encode(ext_ca.read_bytes()).decode()

    lock = threading.Lock()
    state: dict = {"pods": [], "cpu_milli": 200, "external_milli": 35000, "requests": []}
    ext_server, ext_port = start_metrics_extension_server(host_ip, ext_crt, ext_key, front_ca, state, lock)

    def observe() -> tuple[int, int]:
        ready = ready_pods_for(k, "app=gate-web")
        with lock:
            state["pods"] = ready
        dep = k.json("get", "deployment", "gate-web", "-n", NS)
        return dep["spec"].get("replicas", 0), len(ready)

    try:
        k.apply(
            {
                "apiVersion": "v1",
                "kind": "Service",
                "metadata": {"name": svc_name, "namespace": svc_ns},
                "spec": {"ports": [{"name": "https", "port": 443, "targetPort": ext_port, "protocol": "TCP"}]},
            }
        )
        k.apply(
            {
                "apiVersion": "discovery.k8s.io/v1",
                "kind": "EndpointSlice",
                "metadata": {
                    "name": f"{svc_name}-1",
                    "namespace": svc_ns,
                    "labels": {"kubernetes.io/service-name": svc_name},
                },
                "addressType": "IPv4",
                "ports": [{"name": "https", "port": ext_port, "protocol": "TCP"}],
                "endpoints": [{"addresses": [host_ip], "conditions": {"ready": True}}],
            }
        )
        for group in ("metrics.k8s.io", "external.metrics.k8s.io"):
            api_svc_name = f"v1beta1.{group}"
            api_svc_spec = {
                "group": group,
                "version": "v1beta1",
                "groupPriorityMinimum": 100,
                "versionPriority": 100,
                "caBundle": ca_b64,
                "service": {"namespace": svc_ns, "name": svc_name, "port": 443},
            }
            if k.get_or_none("apiservice", api_svc_name) is not None:
                k.ok("patch", "apiservice", api_svc_name, "--type=merge", "-p", json.dumps({"spec": api_svc_spec}))
            else:
                k.apply(
                    {
                        "apiVersion": "apiregistration.k8s.io/v1",
                        "kind": "APIService",
                        "metadata": {"name": api_svc_name},
                        "spec": api_svc_spec,
                    }
                )
        for name in ("v1beta1.metrics.k8s.io", "v1beta1.external.metrics.k8s.io"):
            until(
                f"APIService {name} becomes Available=True",
                30,
                lambda n=name: (
                    lambda o: o
                    if conditions(o).get("Available", {}).get("status") == "True"
                    and conditions(o).get("Available", {}).get("reason") == "Passed"
                    else None
                )(k.json("get", "apiservice", n)),
            )

        # Direct kubectl --raw requests prove the aggregation proxy routes both groups.
        raw_res = json.loads(k.ok("get", "--raw", f"/apis/metrics.k8s.io/v1beta1/namespaces/{NS}/pods"))
        expect(raw_res.get("kind") == "PodMetricsList", f"raw metrics.k8s.io reply: {raw_res}")
        raw_ext = json.loads(k.ok("get", "--raw", f"/apis/external.metrics.k8s.io/v1beta1/namespaces/{NS}/queue-depth"))
        expect(raw_ext.get("kind") == "ExternalMetricValueList", f"raw external.metrics.k8s.io reply: {raw_ext}")

        until("gate-web has 1 Ready pod", 30, lambda: observe() == (1, 1))
        # Wait past the 5s metric window so current-time samples follow Pod readiness.
        time.sleep(6.0)

        # 1. External metrics.k8s.io override: CPU 50% target, 100m request: 200m -> 4, 10m -> 1.
        #    (The built-in phase left the HPA at a 400% target; restore 50% only now
        #    that the override, not the built-in 100%, serves metrics.k8s.io.)
        k.apply(hpa_base)
        until("HPA scales Deployment up to 4 on external CPU metric override", 60, lambda: observe()[0] == 4, interval=1.0)
        hpa_cpu = until(
            "HPA status records desiredReplicas=4 and averageUtilization=200",
            30,
            lambda: (
                lambda o: o
                if o.get("status", {}).get("desiredReplicas") == 4
                and conditions(o).get("ScalingActive", {}).get("status") == "True"
                and o.get("status", {}).get("currentMetrics", [{}])[0]
                .get("resource", {})
                .get("current", {})
                .get("averageUtilization")
                == 200
                else None
            )(k.json("get", "horizontalpodautoscalers.v2.autoscaling", "gate-web", "-n", NS)),
        )
        until("4 Ready pods after external CPU scale-up", 45, lambda: observe() == (4, 4), interval=1.0)
        time.sleep(6.0)

        with lock:
            state["cpu_milli"] = 10
        until("HPA scales Deployment down to 1 on external CPU metric override", 60, lambda: observe()[0] == 1, interval=1.0)
        until("1 Ready pod after external CPU scale-down", 45, lambda: observe() == (1, 1), interval=1.0)

        # 2. External metric (queue-depth AverageValue 10 with label selector queue=jobs): 35 -> 4, 5 -> 1.
        hpa_ext = {
            **hpa_base,
            "spec": {
                **hpa_base["spec"],
                "metrics": [
                    {
                        "type": "External",
                        "external": {
                            "metric": {
                                "name": "queue-depth",
                                "selector": {"matchLabels": {"queue": "jobs"}},
                            },
                            "target": {"type": "AverageValue", "averageValue": "10"},
                        },
                    }
                ],
            },
        }
        k.apply(hpa_ext)
        until("HPA scales Deployment up to 4 on external metric", 45, lambda: observe()[0] == 4, interval=1.0)
        hpa_ext_status = until(
            "HPA status records External currentMetric",
            30,
            lambda: (
                lambda o: o
                if o.get("status", {}).get("desiredReplicas") == 4
                and o.get("status", {}).get("currentMetrics", [{}])[0].get("type") == "External"
                else None
            )(k.json("get", "horizontalpodautoscalers.v2.autoscaling", "gate-web", "-n", NS)),
        )
        with lock:
            state["external_milli"] = 5000
        until("HPA scales Deployment down to 1 on external metric", 60, lambda: observe()[0] == 1, interval=1.0)

        with lock:
            reqs = list(state["requests"])
        cm_res = [
            r
            for r in reqs
            if r[0] == f"/apis/metrics.k8s.io/v1beta1/namespaces/{NS}/pods"
            and r[2] == "system:rk-controller-manager"
            and r[1].get("labelSelector") == ["app=gate-web"]
        ]
        cm_ext = [
            r
            for r in reqs
            if r[0] == f"/apis/external.metrics.k8s.io/v1beta1/namespaces/{NS}/queue-depth"
            and r[2] == "system:rk-controller-manager"
            and r[1].get("labelSelector") == ["queue=jobs"]
        ]
        expect(cm_res, f"extension server saw no controller-manager resource metrics request with labelSelector=app=gate-web: {reqs}")
        expect(cm_ext, f"extension server saw no controller-manager external metrics request with labelSelector=queue=jobs: {reqs}")
        return json.dumps(
            {
                "builtin_metrics_cpu": {"up": 4, "down": 1},
                "apiservices": ["v1beta1.metrics.k8s.io", "v1beta1.external.metrics.k8s.io"],
                "resource_cpu": {
                    "up": hpa_cpu["status"]["desiredReplicas"],
                    "avg_utilization": hpa_cpu["status"]["currentMetrics"][0]["resource"]["current"][
                        "averageUtilization"
                    ],
                    "down": 1,
                },
                "external_queue_depth": {
                    "up": hpa_ext_status["status"]["desiredReplicas"],
                    "avg_value": hpa_ext_status["status"]["currentMetrics"][0]["external"]["current"].get(
                        "averageValue"
                    ),
                    "down": 1,
                },
                "controller_manager_requests": {"resource": len(cm_res), "external": len(cm_ext)},
            }
        )
    finally:
        ext_server.shutdown()
        ext_server.server_close()
        # Restore the built-in Local metrics APIService and remove the external one.
        k.run(
            "patch",
            "apiservice",
            "v1beta1.metrics.k8s.io",
            "--type=merge",
            "-p",
            json.dumps({"spec": {"service": None, "caBundle": None}}),
        )
        for kind_and_name in (
            ("apiservice", "v1beta1.external.metrics.k8s.io"),
            ("hpa", "gate-web", "-n", NS),
            ("deployment", "gate-web", "-n", NS),
            ("endpointslice", f"{svc_name}-1", "-n", svc_ns),
            ("service", svc_name, "-n", svc_ns),
        ):
            k.run("delete", *kind_and_name, "--wait=false", "--ignore-not-found=true")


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
        "--enable-metrics-api",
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
        print(f"ERROR: {args.bin} not found; build it with `tools/lib/build-rk.sh --default-profile gate` (prints the bin dir)", file=sys.stderr)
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
                            "apiservices.apiregistration.k8s.io",
                            "persistentvolumeclaims",
                            "resourcequotas",
                        }
                        <= set(resources),
                        f"api-resources: {resources}",
                    ),
                    expect(
                        {
                            "batch/v1",
                            "autoscaling/v2",
                            "autoscaling/v1",
                            "certificates.k8s.io/v1",
                            "apiregistration.k8s.io/v1",
                            "metrics.k8s.io/v1beta1",
                        }
                        <= set(versions),
                        f"api-versions: {versions}",
                    ),
                    "batch/v1 jobs+cronjobs, autoscaling/v2+v1, certificates.k8s.io/v1, apiregistration.k8s.io/v1",
                )[-1],
            ),
            ("pvc-in-use-survives-delete", lambda: check_pvc_protection(k)),
            ("csr-kubelet-serving", lambda: check_csr(k, workdir)),
            ("hpa-api-and-conditions", lambda: check_hpa_surface(k)),
            ("hpa-scales-on-resource-and-external-metrics", lambda: check_hpa_scaling(k, workdir)),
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
