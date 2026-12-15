#!/usr/bin/env python3
"""Shipped-server conformance gate for the 3 round-R2 controllers in `rk-controllers-rest`.

Starts the RELEASE `rustkube-server-single` binary (`--single-node --fake-runtime
--ephemeral --no-proxy`) and drives it with pinned `kubectl v1.37` across:
  1. `discovery`: `v1` `replicationcontrollers`, `endpoints`, and `discovery.k8s.io/v1` `endpointslices`.
  2. `replicationcontroller-lifecycle`: selector defaulting, validation rejection,
     pod creation, scale up/down via `kubectl scale`, orphan adoption on creation,
     label-change pod release + replacement, status counts.
  3. `endpoints-selector-backed`: selector-backed Service + Ready/NotReady pods ->
     `kubectl get endpoints` reflects addresses/notReadyAddresses and named ports,
     updates on pod delete, cleans up on Service delete; selector-less manual
     Endpoints stay untouched.
  4. `endpointslice-mirroring`: selector-less Service + manual `v1/Endpoints` ->
     mirrored `EndpointSlice` appears with
     `endpointslice.kubernetes.io/managed-by: endpointslicemirroring-controller.k8s.io`,
     `kubernetes.io/service-name`, and `ownerReferences` -> `Endpoints`; updates on
     Endpoints edit; honors `skip-mirror`; cleans up on Endpoints delete.
"""

from __future__ import annotations

import argparse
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
NODE_NAME = "gate-conformance-node"
NS = "default"


class CheckFailed(Exception):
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
    while True:
        try:
            res = probe()
        except CheckFailed as e:
            res = None
            what = f"{what} ({e})"
        if res:
            return res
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
            expect(
                "NotFound" in res.stderr or "not found" in res.stderr,
                f"kubectl get {' '.join(args)}: {res.stderr.strip()}",
            )
            return None
        return json.loads(res.stdout)

    def create(self, doc: dict) -> subprocess.CompletedProcess[str]:
        return self.run("create", "-f", "-", stdin=json.dumps(doc))

    def apply(self, doc: dict) -> None:
        self.ok("apply", "-f", "-", stdin=json.dumps(doc))


def check_replication_controller(k: Kubectl) -> str:
    # 1. Validation rejects mismatched selector vs template labels.
    bad_rc = {
        "apiVersion": "v1",
        "kind": "ReplicationController",
        "metadata": {"name": "bad-rc", "namespace": NS},
        "spec": {
            "replicas": 1,
            "selector": {"app": "wrong"},
            "template": {
                "metadata": {"labels": {"app": "right"}},
                "spec": {"containers": [{"name": "c", "image": "busybox:1.36"}]},
            },
        },
    }
    bad = k.create(bad_rc)
    expect(bad.returncode != 0, "expected mismatched RC selector to fail validation")

    # 2. Create orphan pod BEFORE RC so RC must adopt it on creation.
    orphan = {
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {"name": "rc-orphan", "namespace": NS, "labels": {"app": "rc-gate"}},
        "spec": {"containers": [{"name": "c", "image": "busybox:1.36"}]},
    }
    expect(k.create(orphan).returncode == 0, "failed creating orphan pod")

    # 3. Create RC with omitted spec.selector (defaulted from template labels), replicas=2.
    rc = {
        "apiVersion": "v1",
        "kind": "ReplicationController",
        "metadata": {"name": "rc-gate", "namespace": NS},
        "spec": {
            "replicas": 2,
            "template": {
                "metadata": {"labels": {"app": "rc-gate"}},
                "spec": {"containers": [{"name": "c", "image": "busybox:1.36"}]},
            },
        },
    }
    res = k.create(rc)
    expect(res.returncode == 0, f"failed creating rc-gate: {res.stderr.strip()}")
    rc_obj = k.json("get", "rc", "rc-gate", "-n", NS)
    rc_uid = rc_obj["metadata"]["uid"]
    expect(rc_obj["spec"].get("selector") == {"app": "rc-gate"}, f"selector not defaulted: {rc_obj['spec']}")

    def adopted_and_ready():
        cur = k.json("get", "rc", "rc-gate", "-n", NS)
        orp = k.json("get", "pod", "rc-orphan", "-n", NS)
        owners = orp["metadata"].get("ownerReferences", [])
        adopted = any(o.get("uid") == rc_uid and o.get("controller") is True for o in owners)
        st = cur.get("status", {})
        return adopted and st.get("replicas") == 2 and st.get("readyReplicas") == 2 and st.get("availableReplicas") == 2

    until("RC adopts orphan and reaches 2/2 ready", 45, adopted_and_ready)

    # 4. Scale up 2 -> 3 via `kubectl scale`.
    k.ok("scale", "rc/rc-gate", "-n", NS, "--replicas=3")
    until(
        "RC scales up to 3/3 ready",
        45,
        lambda: (
            (st := k.json("get", "rc", "rc-gate", "-n", NS).get("status", {}))
            and st.get("replicas") == 3
            and st.get("readyReplicas") == 3
        ),
    )

    # 5. Relabel orphan pod -> RC releases it and maintains 3 owned pods.
    k.ok("label", "pod/rc-orphan", "-n", NS, "app=released", "--overwrite")

    def released_and_replaced():
        orp = k.json("get", "pod", "rc-orphan", "-n", NS)
        still_owned = any(
            o.get("uid") == rc_uid and o.get("controller") is True
            for o in orp["metadata"].get("ownerReferences", [])
        )
        pods = k.json("get", "pods", "-n", NS)["items"]
        owned = sum(
            1
            for p in pods
            if any(
                o.get("uid") == rc_uid and o.get("controller") is True
                for o in p["metadata"].get("ownerReferences", [])
            )
            and p["metadata"].get("deletionTimestamp") is None
        )
        return (not still_owned) and owned == 3

    until("RC releases relabeled pod and replaces it", 45, released_and_replaced)

    # 6. Scale down 3 -> 1 via `kubectl scale`.
    k.ok("scale", "rc/rc-gate", "-n", NS, "--replicas=1")
    until(
        "RC scales down to 1/1 ready",
        45,
        lambda: (
            (st := k.json("get", "rc", "rc-gate", "-n", NS).get("status", {}))
            and st.get("replicas") == 1
            and st.get("readyReplicas") == 1
        ),
    )

    return "defaulting + validation + orphan adoption + scale 2->3->1 + relabel release/replace verified"


def check_endpoints_selector_backed(k: Kubectl) -> str:
    # 1. Selector-backed Service with named targetPort.
    svc = {
        "apiVersion": "v1",
        "kind": "Service",
        "metadata": {"name": "ep-gate-svc", "namespace": NS},
        "spec": {
            "selector": {"app": "ep-gate"},
            "ports": [{"name": "http", "port": 80, "targetPort": "web", "protocol": "TCP"}],
        },
    }
    expect(k.create(svc).returncode == 0, "failed creating ep-gate-svc")

    # Empty Endpoints must be created even with 0 matching pods.
    until(
        "empty Endpoints created for selector Service",
        30,
        lambda: (ep := k.get_or_none("endpoints", "ep-gate-svc", "-n", NS)) is not None
        and ep["metadata"].get("labels", {}).get("endpoints.kubernetes.io/managed-by") == "endpoint-controller",
    )

    # 2. Create a matching pod; fake kubelet assigns PodIP and marks Ready=True.
    pod = {
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {"name": "ep-gate-pod-1", "namespace": NS, "labels": {"app": "ep-gate"}},
        "spec": {
            "containers": [
                {
                    "name": "web",
                    "image": "busybox:1.36",
                    "ports": [{"name": "web", "containerPort": 3000, "protocol": "TCP"}],
                }
            ]
        },
    }
    expect(k.create(pod).returncode == 0, "failed creating ep-gate-pod-1")

    def has_ready_addr():
        ep = k.get_or_none("endpoints", "ep-gate-svc", "-n", NS)
        if not ep:
            return None
        subsets = ep.get("subsets") or []
        if len(subsets) != 1:
            return None
        addrs = subsets[0].get("addresses") or []
        ports = subsets[0].get("ports") or []
        if len(addrs) == 1 and len(ports) == 1 and ports[0].get("port") == 3000:
            return addrs[0]["ip"]
        return None

    ip1 = until("Endpoints populated with Ready address on port 3000", 45, has_ready_addr)

    # 3. Patch pod status to Ready=False -> address moves to notReadyAddresses!
    k.ok(
        "patch",
        "pod/ep-gate-pod-1",
        "-n",
        NS,
        "--subresource=status",
        "--type=merge",
        "-p",
        json.dumps(
            {
                "status": {
                    "phase": "Running",
                    "podIP": ip1,
                    "podIPs": [{"ip": ip1}],
                    "conditions": [{"type": "Ready", "status": "False"}],
                }
            }
        ),
    )

    def has_not_ready_addr():
        ep = k.get_or_none("endpoints", "ep-gate-svc", "-n", NS)
        if not ep:
            return False
        subsets = ep.get("subsets") or []
        if len(subsets) != 1:
            return False
        return (
            not (subsets[0].get("addresses") or [])
            and len(subsets[0].get("notReadyAddresses") or []) == 1
            and subsets[0]["notReadyAddresses"][0]["ip"] == ip1
        )

    until("Endpoints moves unready pod to notReadyAddresses", 30, has_not_ready_addr)

    # 4. Delete pod -> subsets become empty; delete Service -> Endpoints deleted.
    k.ok("delete", "pod/ep-gate-pod-1", "-n", NS)
    until(
        "Endpoints emptied after pod deletion",
        30,
        lambda: (ep := k.get_or_none("endpoints", "ep-gate-svc", "-n", NS)) is not None
        and not (ep.get("subsets") or []),
    )
    k.ok("delete", "service/ep-gate-svc", "-n", NS)
    until(
        "Endpoints deleted after Service deletion",
        30,
        lambda: k.get_or_none("endpoints", "ep-gate-svc", "-n", NS) is None,
    )

    return f"empty->ready({ip1}:3000)->notReady->empty->deleted verified via kubectl get endpoints"


def check_endpointslice_mirroring(k: Kubectl) -> str:
    # 1. Selector-less Service + manual v1/Endpoints.
    svc = {
        "apiVersion": "v1",
        "kind": "Service",
        "metadata": {"name": "mirror-gate-svc", "namespace": NS},
        "spec": {"ports": [{"name": "http", "port": 80, "protocol": "TCP"}]},
    }
    expect(k.create(svc).returncode == 0, "failed creating mirror-gate-svc")

    ep = {
        "apiVersion": "v1",
        "kind": "Endpoints",
        "metadata": {"name": "mirror-gate-svc", "namespace": NS},
        "subsets": [
            {
                "addresses": [{"ip": "10.1.2.3"}],
                "ports": [{"name": "http", "port": 80, "protocol": "TCP"}],
            }
        ],
    }
    expect(k.create(ep).returncode == 0, "failed creating manual Endpoints")
    ep_uid = k.json("get", "endpoints", "mirror-gate-svc", "-n", NS)["metadata"]["uid"]

    def mirrored_slices():
        return k.json(
            "get",
            "endpointslices.discovery.k8s.io",
            "-n",
            NS,
            "-l",
            "kubernetes.io/service-name=mirror-gate-svc,endpointslice.kubernetes.io/managed-by=endpointslicemirroring-controller.k8s.io",
        )["items"]

    def has_ip(expected_ip: str):
        items = mirrored_slices()
        if len(items) != 1:
            return False
        s = items[0]
        owners = s["metadata"].get("ownerReferences", [])
        owner_ok = any(o.get("kind") == "Endpoints" and o.get("uid") == ep_uid and o.get("controller") is True for o in owners)
        eps = s.get("endpoints") or []
        ports = s.get("ports") or []
        return (
            owner_ok
            and len(ports) == 1
            and ports[0].get("port") == 80
            and len(eps) == 1
            and eps[0].get("addresses") == [expected_ip]
            and eps[0].get("conditions", {}).get("ready") is True
        )

    until("mirrored EndpointSlice created with 10.1.2.3:80", 30, lambda: has_ip("10.1.2.3"))

    # 2. Update manual Endpoints -> mirrored EndpointSlice updates to 10.2.3.4.
    k.ok(
        "patch",
        "endpoints/mirror-gate-svc",
        "-n",
        NS,
        "--type=merge",
        "-p",
        json.dumps(
            {
                "subsets": [
                    {
                        "addresses": [{"ip": "10.2.3.4"}],
                        "ports": [{"name": "http", "port": 80, "protocol": "TCP"}],
                    }
                ]
            }
        ),
    )
    until("mirrored EndpointSlice updated to 10.2.3.4:80", 30, lambda: has_ip("10.2.3.4"))

    # 3. Label Endpoints skip-mirror=true -> mirrored EndpointSlice deleted.
    k.ok("label", "endpoints/mirror-gate-svc", "-n", NS, "endpointslice.kubernetes.io/skip-mirror=true")
    until("skip-mirror removes mirrored slice", 30, lambda: len(mirrored_slices()) == 0)

    # 4. Remove skip-mirror -> recreated; delete Endpoints -> cleaned up.
    k.ok("label", "endpoints/mirror-gate-svc", "-n", NS, "endpointslice.kubernetes.io/skip-mirror-")
    until("removing skip-mirror recreates mirrored slice", 30, lambda: has_ip("10.2.3.4"))

    k.ok("delete", "endpoints/mirror-gate-svc", "-n", NS)
    until("deleting Endpoints deletes mirrored EndpointSlice", 30, lambda: len(mirrored_slices()) == 0)

    return "manual Endpoints create(10.1.2.3)->update(10.2.3.4)->skip-mirror->delete cleanup verified"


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
    p.add_argument("--kubectl", type=Path, default=None, help="kubectl v1.37 binary (default: pinned skew-harness one)")
    p.add_argument("--report", type=Path, default=None)
    p.add_argument("--keep-workdir", action="store_true")
    p.add_argument("--only", default="", help="comma-separated check names to run")
    args = p.parse_args(argv)

    if not args.bin.is_file():
        print(f"ERROR: {args.bin} not found; build with `tools/lib/build-rk.sh --default-profile gate` (prints the bin dir)", file=sys.stderr)
        return 1

    kubectl_bin = args.kubectl
    if kubectl_bin is None:
        sys.path.insert(0, str(SKEW_DIR))
        from skewharness import install as skew_install  # noqa: E402

        kubectl_bin = skew_install.resolve(skew_install.default_cache_dir(), "kubectl", "1.37")

    workdir = Path(tempfile.mkdtemp(prefix="rk-controllers-conformance-"))
    report: dict = {"gate": "test-conformance-controllers", "binary": str(args.bin), "checks": []}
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
        resources = set(k.ok("api-resources", "-o", "name").split())
        versions = set(k.ok("api-versions").split())

        checks = [
            (
                "discovery",
                lambda: (
                    expect(
                        {"replicationcontrollers", "endpoints", "endpointslices.discovery.k8s.io"} <= resources,
                        f"missing api-resources: {sorted(resources)}",
                    ),
                    expect({"v1", "discovery.k8s.io/v1"} <= versions, f"missing api-versions: {sorted(versions)}"),
                    "v1 replicationcontrollers+endpoints, discovery.k8s.io/v1 endpointslices",
                )[-1],
            ),
            ("replicationcontroller-lifecycle", lambda: check_replication_controller(k)),
            ("endpoints-selector-backed", lambda: check_endpoints_selector_backed(k)),
            ("endpointslice-mirroring", lambda: check_endpointslice_mirroring(k)),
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
        report["result"] = "pass" if statuses == {"pass"} else "fail"
        text = json.dumps(report, indent=2)
        if args.report:
            args.report.write_text(text + "\n")
        print(text)
        if args.keep_workdir or report["result"] == "fail":
            print(f"workdir kept: {workdir}", file=sys.stderr)
        else:
            shutil.rmtree(workdir, ignore_errors=True)
    return 0 if report["result"] == "pass" else 1


if __name__ == "__main__":
    sys.exit(main())
