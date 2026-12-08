#!/usr/bin/env python3
"""prepull.py: pull the upstream e2e images into a running single-node cluster BEFORE ginkgo starts.

Cold image pulls are most of the run-to-run variance of conformance spec times (agnhost 8-16 s,
glibc-dns-testing 36-60 s, etcd 25 s, each paid inside whichever spec first needs the image).
Pre-pulling moves that time out of the timed specs, so spec durations compare across runs.

It asks the pinned `e2e.test --list-images` for the image list (dropping the deliberately
unpullable ones), then runs one throwaway pod per image (`imagePullPolicy: IfNotPresent`, the
image's own entrypoint) in a private namespace, at most --parallel at a time, through the
cluster's own kubelet: the real pull path, nothing outside the cluster is touched. A pod
counts as pulled once its container got past image pulling (running, terminated, or any
non-pull waiting reason); ImagePullBackOff / InvalidImageName / ErrImageNeverPull are
failures. Failed or timed-out pulls are reported, never fatal: the spec that needs the
image pulls it itself, exactly as without this step. The namespace is always deleted and
waited for, so nothing of the pre-pull is left when the suite starts.

Usage: prepull.py --e2e E2E_TEST --kubectl KUBECTL --kubeconfig KUBECONFIG
                  [--timeout SECS] [--parallel N] [--namespace NS]
Prints one JSON summary line on stdout. Exit codes: 0 done (see `failed` / `timed_out`),
2 usage, 3 `e2e.test --list-images` failed, 4 the namespace already exists or could not be
created, 5 the namespace could not be deleted (the cluster is NOT clean: do not run the suite).
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import time
from typing import Any, Callable

DEFAULT_NAMESPACE = "rk-prepull"
# `--list-images` also names images that specs expect to FAIL to pull, or that need registry
# credentials the conformance cluster does not have.
UNPULLABLE = (
    re.compile(r"^invalid\."),
    re.compile(r"/invalid/"),
    re.compile(r"authenticated-image-pulling"),
    re.compile(r"(^|/)nonexistent"),
)
IMAGE_RE = re.compile(r"^[a-z0-9][a-z0-9.\-]*(:[0-9]+)?(/[a-z0-9._\-]+)+(:[A-Za-z0-9._\-]+)?(@sha256:[0-9a-f]{64})?$")
PULL_FAILED = {"ImagePullBackOff", "InvalidImageName", "ErrImageNeverPull"}
STILL_PULLING = {"", "ContainerCreating", "PodInitializing", "ErrImagePull"}


def parse_image_list(text: str) -> list[str]:
    """Image references from `e2e.test --list-images` output, deduplicated, in output order;
    log noise and the deliberately unpullable images are dropped."""
    out: list[str] = []
    for line in text.splitlines():
        ref = line.strip()
        if not IMAGE_RE.match(ref) or any(rx.search(ref) for rx in UNPULLABLE) or ref in out:
            continue
        out.append(ref)
    return out


def pod_name(i: int) -> str:
    return f"prepull-{i:03d}"


def namespace_manifest(ns: str) -> dict[str, Any]:
    return {
        "apiVersion": "v1",
        "kind": "Namespace",
        "metadata": {"name": ns, "labels": {"pod-security.kubernetes.io/enforce": "privileged"}},
    }


def pod_manifest(ns: str, i: int, image: str) -> dict[str, Any]:
    return {
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {"name": pod_name(i), "namespace": ns, "labels": {"app": "rk-prepull"}},
        "spec": {
            "restartPolicy": "Never",
            "automountServiceAccountToken": False,
            "terminationGracePeriodSeconds": 0,
            "enableServiceLinks": False,
            "tolerations": [{"operator": "Exists"}],
            "containers": [{"name": "pull", "image": image, "imagePullPolicy": "IfNotPresent"}],
        },
    }


def classify(pod: dict[str, Any]) -> str:
    """`pending`, `pulled` or `failed:<reason>` for one pre-pull pod."""
    statuses = (pod.get("status") or {}).get("containerStatuses") or []
    if not statuses:
        return "pending"
    state = statuses[0].get("state") or {}
    if "running" in state or "terminated" in state:
        return "pulled"
    reason = (state.get("waiting") or {}).get("reason") or ""
    if reason in PULL_FAILED:
        return f"failed:{reason}"
    if reason in STILL_PULLING:
        return "pending"
    # CreateContainerError, RunContainerError, CrashLoopBackOff, ...: the image is on the node.
    return "pulled"


Kubectl = Callable[..., subprocess.CompletedProcess]


def make_kubectl(kubectl: str, kubeconfig: str) -> Kubectl:
    def run(*args: str, stdin: str | None = None, timeout: float = 60) -> subprocess.CompletedProcess:
        return subprocess.run(
            [kubectl, "--kubeconfig", kubeconfig, *args],
            input=stdin, capture_output=True, text=True, timeout=timeout, check=False,
        )
    return run


def prepull(k: Kubectl, ns: str, images: list[str], timeout: float, parallel: int,
            clock: Callable[[], float] = time.monotonic, sleep: Callable[[float], None] = time.sleep) -> dict[str, Any]:
    """Runs the pre-pull; always deletes the namespace it created (exit-code fields in the result)."""
    started = clock()
    result: dict[str, Any] = {"namespace": ns, "images": len(images), "pulled": [], "failed": {}, "timed_out": []}
    if k("get", "namespace", ns).returncode == 0:
        result["error"] = f"namespace {ns} already exists (not ours; refusing)"
        result["exit"] = 4
        return result
    r = k("apply", "-f", "-", stdin=json.dumps(namespace_manifest(ns)))
    if r.returncode != 0:
        result["error"] = f"create namespace {ns}: {r.stderr.strip()[-300:]}"
        result["exit"] = 4
        return result
    try:
        # ServiceAccount admission rejects pods until the namespace's `default` SA exists.
        sa_deadline = clock() + 30
        while k("get", "serviceaccount", "default", "-n", ns).returncode != 0 and clock() < sa_deadline:
            sleep(0.5)
        todo = list(enumerate(images))
        active: dict[str, str] = {}
        deadline = started + timeout
        while (todo or active) and clock() < deadline:
            while todo and len(active) < parallel:
                i, image = todo.pop(0)
                cr = k("apply", "-f", "-", stdin=json.dumps(pod_manifest(ns, i, image)))
                if cr.returncode != 0:
                    result["failed"][image] = f"create: {cr.stderr.strip()[-200:]}"
                    continue
                active[pod_name(i)] = image
            if not active:
                break
            sleep(2)
            gr = k("get", "pods", "-n", ns, "-o", "json")
            if gr.returncode != 0:
                continue
            for pod in json.loads(gr.stdout).get("items", []):
                name = (pod.get("metadata") or {}).get("name", "")
                if name not in active:
                    continue
                verdict = classify(pod)
                if verdict == "pulled":
                    result["pulled"].append(active.pop(name))
                elif verdict.startswith("failed:"):
                    result["failed"][active.pop(name)] = verdict.split(":", 1)[1]
        result["timed_out"] = [*active.values(), *(img for _, img in todo)]
    finally:
        dr = k("delete", "namespace", ns, "--wait=true", "--timeout=300s", timeout=330)
        gone = k("get", "namespace", ns).returncode != 0
        result["namespace_deleted"] = gone
        if not gone:
            result["error"] = f"namespace {ns} still present after delete (rc={dr.returncode}): {dr.stderr.strip()[-300:]}"
            result["exit"] = 5
    result.setdefault("exit", 0)
    result["seconds"] = round(clock() - started, 1)
    return result


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__.split("\n\n", 1)[0], allow_abbrev=False)
    p.add_argument("--e2e", required=True, help="pinned upstream e2e.test binary")
    p.add_argument("--kubectl", required=True, help="kubectl binary")
    p.add_argument("--kubeconfig", required=True, help="admin kubeconfig of the cluster under test")
    p.add_argument("--timeout", type=float, default=900.0, help="overall pull budget in seconds (default 900)")
    p.add_argument("--parallel", type=int, default=6, help="pre-pull pods in flight (default 6)")
    p.add_argument("--namespace", default=DEFAULT_NAMESPACE, help=f"private namespace (default {DEFAULT_NAMESPACE})")
    try:
        args = p.parse_args(argv)
    except SystemExit as e:
        return 0 if e.code == 0 else 2
    if args.timeout <= 0 or args.parallel < 1 or not re.fullmatch(r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?", args.namespace):
        print("prepull: --timeout must be > 0, --parallel >= 1, --namespace a DNS label", file=sys.stderr)
        return 2
    try:
        listed = subprocess.run([args.e2e, "--list-images"], capture_output=True, text=True, timeout=120, check=False)
    except (OSError, subprocess.TimeoutExpired) as e:
        print(f"prepull: {args.e2e} --list-images: {e}", file=sys.stderr)
        return 3
    images = parse_image_list(listed.stdout)
    if listed.returncode != 0 or not images:
        print(f"prepull: {args.e2e} --list-images rc={listed.returncode}, {len(images)} images", file=sys.stderr)
        return 3
    result = prepull(make_kubectl(args.kubectl, args.kubeconfig), args.namespace, images, args.timeout, args.parallel)
    print(json.dumps(result, sort_keys=True))
    return int(result["exit"])


if __name__ == "__main__":
    sys.exit(main())
