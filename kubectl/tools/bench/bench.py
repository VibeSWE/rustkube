#!/usr/bin/env python3
"""Offline differential benchmark harness for Go kubectl vs Rust kctl.

Usage:
    bench.py run --bin <kubectl-or-kctl> --out <report.json> [--iterations N]
                 [--kustomize-dir DIR] [--list-iterations N] [--pod-count N]
    bench.py diff <baseline.json> <candidate.json> [--json]
    bench.py gate-check --baseline <go.json> --candidate <kctl.json>

Stdlib-only, works unchanged against upstream Go kubectl and Rust kctl.
Cluster benchmarks run against a loopback mock apiserver serving deterministic
10,000-pod PodList/Table payloads pre-built in memory once before timing, with
a fresh temp kubeconfig and a pre-warmed temp discovery cache. Other child
benchmarks run with KUBECONFIG=/dev/null so no cluster or kubeconfig state can
affect measurements, and peak RSS is captured from wait4(2) rusage per child
process (KiB on Linux).
"""

from __future__ import annotations

import argparse
import datetime as _dt
import json
import os
import socket
import sys
import tempfile
import threading
import time
import urllib.parse
import warnings
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Iterable, Sequence

SCHEMA_VERSION = 1
OFFLINE_KUBECONFIG = "/dev/null"
DEFAULT_ITERATIONS = 15
DEFAULT_LIST_ITERATIONS = 5
DEFAULT_POD_COUNT = 10_000
GATE_MAX_COLD_P50_MS = 3.0
GATE_MIN_KUSTOMIZE_SPEEDUP = 5.0
GATE_MIN_LIST_SPEEDUP = 4.0
GATE_MIN_RSS_RATIO = 3.0
GATE_MAX_BINARY_SIZE_BYTES = 12 * 1024 * 1024


class BenchError(RuntimeError):
    """User-facing benchmark error."""


@dataclass
class ChildResult:
    exit_code: int
    elapsed_ms: float
    peak_rss_kib: int
    stdout: str
    stderr: str


@dataclass(frozen=True)
class Workload:
    name: str
    argv: tuple[str, ...]
    display_argv: tuple[str, ...]
    optional: bool = False
    iterations: int | None = None
    env: dict[str, str] | None = None
    expected_stdout_lines: int | None = None


def percentile(values: Iterable[float], q: float) -> float:
    """Return the q-th percentile of *values* using linear interpolation (R-7).

    q must be in [0, 100]. The input is sorted without mutating the caller's
    sequence. Raises ValueError for an empty sample or an out-of-range q.
    """
    if not isinstance(q, (int, float)) or q < 0 or q > 100:
        raise ValueError("percentile q must be between 0 and 100")
    ordered = sorted(float(v) for v in values)
    if not ordered:
        raise ValueError("percentile requires at least one value")
    if len(ordered) == 1:
        return ordered[0]
    pos = (len(ordered) - 1) * float(q) / 100.0
    lo = int(pos)
    hi = min(lo + 1, len(ordered) - 1)
    frac = pos - lo
    return ordered[lo] + (ordered[hi] - ordered[lo]) * frac


def offline_env() -> dict[str, str]:
    env = os.environ.copy()
    env["KUBECONFIG"] = OFFLINE_KUBECONFIG
    return env


def _status_to_exit_code(status: int) -> int:
    if os.WIFEXITED(status):
        return os.WEXITSTATUS(status)
    if os.WIFSIGNALED(status):
        return -os.WTERMSIG(status)
    return 1


def run_child_measured(
    argv: Sequence[str],
    env: dict[str, str],
    cwd: str | os.PathLike[str] | None = None,
) -> ChildResult:
    """Run *argv* once and return wall time, exit code and per-child peak RSS.

    Uses fork/exec + wait4(2) so rusage.ru_maxrss belongs to exactly this
    child process (not the high-water mark of earlier children).
    """
    args = [str(a) for a in argv]
    stdout_file = tempfile.TemporaryFile()
    stderr_file = tempfile.TemporaryFile()
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            start = time.perf_counter()
            pid = os.fork()
    except OSError as exc:
        stdout_file.close()
        stderr_file.close()
        raise BenchError(f"failed to fork for {args[0]!r}: {exc}") from exc

    if pid == 0:
        try:
            devnull = os.open(os.devnull, os.O_RDONLY)
            os.dup2(devnull, 0)
            os.dup2(stdout_file.fileno(), 1)
            os.dup2(stderr_file.fileno(), 2)
            if cwd is not None:
                os.chdir(cwd)
            os.execvpe(args[0], args, env)
        except BaseException as exc:  # noqa: BLE001 - child must always exit
            try:
                os.write(2, f"bench.py: failed to exec {args[0]!r}: {exc}\n".encode())
            except Exception:
                pass
            os._exit(127)

    try:
        _, status, rusage = os.wait4(pid, 0)
    except OSError as exc:
        stdout_file.close()
        stderr_file.close()
        raise BenchError(f"failed to wait for child {args[0]!r}: {exc}") from exc
    elapsed_ms = (time.perf_counter() - start) * 1000.0

    stdout_file.seek(0)
    stderr_file.seek(0)
    stdout = stdout_file.read().decode("utf-8", "replace")
    stderr = stderr_file.read().decode("utf-8", "replace")
    stdout_file.close()
    stderr_file.close()

    rss_kib = int(rusage.ru_maxrss)
    if sys.platform == "darwin":
        # macOS reports ru_maxrss in bytes; normalize to KiB.
        rss_kib //= 1024

    return ChildResult(
        exit_code=_status_to_exit_code(status),
        elapsed_ms=elapsed_ms,
        peak_rss_kib=rss_kib,
        stdout=stdout,
        stderr=stderr,
    )


def _write_yaml(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def create_synthetic_kustomize_fixture(root: Path) -> Path:
    """Create a standalone multi-overlay Kustomize tree under *root*.

    The fixture has 20+ resources (24 ConfigMaps plus Namespace, Deployment and
    Service), ConfigMapGenerator entries, merged generators in an overlay, and
    both strategic-merge and JSON6902 patches. Returns the prod overlay path.
    """
    base = root / "base"
    items = base / "items"
    _write_yaml(
        base / "namespace.yaml",
        "apiVersion: v1\nkind: Namespace\nmetadata:\n  name: bench\n",
    )
    _write_yaml(
        base / "deployment.yaml",
        """apiVersion: apps/v1
kind: Deployment
metadata:
  name: bench-app
  labels:
    app: bench-app
spec:
  replicas: 1
  selector:
    matchLabels:
      app: bench-app
  template:
    metadata:
      labels:
        app: bench-app
    spec:
      containers:
        - name: app
          image: ghcr.io/example/bench-app:1.0.0
          ports:
            - name: http
              containerPort: 8080
          env:
            - name: LOG_LEVEL
              value: info
""",
    )
    _write_yaml(
        base / "service.yaml",
        """apiVersion: v1
kind: Service
metadata:
  name: bench-svc
  labels:
    app: bench-app
spec:
  selector:
    app: bench-app
  ports:
    - name: http
      port: 80
      targetPort: 8080
""",
    )
    for index in range(1, 25):
        _write_yaml(
            items / f"item-{index:02d}.yaml",
            f"""apiVersion: v1
kind: ConfigMap
metadata:
  name: bench-item-{index:02d}
  labels:
    bench-item: "{index:02d}"
data:
  index: "{index:02d}"
  value: "synthetic-fixture-value-{index:02d}"
""",
        )
    resource_lines = [
        "  - namespace.yaml",
        "  - deployment.yaml",
        "  - service.yaml",
    ]
    resource_lines.extend(f"  - items/item-{index:02d}.yaml" for index in range(1, 25))
    _write_yaml(
        base / "kustomization.yaml",
        """apiVersion: kustomize.config.k8s.io/v1beta1
kind: Kustomization
namespace: bench
resources:
"""
        + "\n".join(resource_lines)
        + """
configMapGenerator:
  - name: app-config
    literals:
      - LOG_LEVEL=info
      - RETRIES=3
      - ENABLE_METRICS=true
      - MAX_CONNECTIONS=128
  - name: feature-flags
    literals:
      - beta=false
      - bulk_apply=true
      - streaming_logs=true
""",
    )

    staging = root / "overlays" / "staging"
    _write_yaml(
        staging / "kustomization.yaml",
        """apiVersion: kustomize.config.k8s.io/v1beta1
kind: Kustomization
resources:
  - ../../base
nameSuffix: -staging
replicas:
  - name: bench-app
    count: 2
patches:
  - target:
      kind: Service
      name: bench-svc
    patch: |-
      - op: replace
        path: /spec/ports/0/port
        value: 8080
""",
    )

    prod = root / "overlays" / "prod"
    _write_yaml(
        prod / "patch-deployment.yaml",
        """apiVersion: apps/v1
kind: Deployment
metadata:
  name: bench-app
spec:
  template:
    spec:
      containers:
        - name: app
          env:
            - name: PROD_MODE
              value: "true"
""",
    )
    _write_yaml(
        prod / "kustomization.yaml",
        """apiVersion: kustomize.config.k8s.io/v1beta1
kind: Kustomization
resources:
  - ../../base
nameSuffix: -prod
configMapGenerator:
  - name: app-config
    behavior: merge
    literals:
      - LOG_LEVEL=warn
replicas:
  - name: bench-app
    count: 5
patches:
  - path: patch-deployment.yaml
    target:
      kind: Deployment
      name: bench-app
  - target:
      kind: Service
      name: bench-svc
    patch: |-
      - op: replace
        path: /spec/ports/0/port
        value: 8443
""",
    )
    return prod


POD_BENCH_JSONPATH_EXPRESSION = (
    r'{range .items[*]}{.metadata.name}{"\t"}{.status.phase}{"\n"}{end}'
)


def _json_bytes(document: Any) -> bytes:
    return json.dumps(document, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def build_pod_list_payloads(pod_count: int) -> tuple[bytes, bytes]:
    """Build deterministic PodList and meta.k8s.io/v1 Table payloads once.

    Returns ``(pod_list_json_bytes, table_json_bytes)`` for *pod_count* pods.
    """
    if pod_count < 1:
        raise BenchError("--pod-count must be >= 1")

    pods: list[dict[str, Any]] = []
    rows: list[dict[str, Any]] = []
    for index in range(pod_count):
        namespace = f"ns-{index % 20:02d}"
        name = f"pod-{index:05d}"
        node = f"node-{index % 64:02d}"
        phase = "Running" if index % 10 != 9 else "Pending"
        ready = "1/1" if phase == "Running" else "0/1"
        restarts = str(index % 5)
        age = f"{1 + index % 30}d"
        pod_ip = f"10.{(index // 65536) % 256}.{(index // 256) % 256}.{index % 256}"
        host_ip = "10.255.0.1"
        image = f"ghcr.io/example/bench-app:{1 + index % 3}.0.0"
        uid = f"uid-{index:08d}"
        creation = "2026-01-01T00:00:00Z"
        labels = {"app": f"bench-app-{index % 10}", "tier": "backend" if index % 2 else "frontend"}

        pods.append({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {
                "name": name,
                "namespace": namespace,
                "uid": uid,
                "creationTimestamp": creation,
                "labels": labels,
            },
            "spec": {
                "nodeName": node,
                "containers": [
                    {
                        "name": "app",
                        "image": image,
                        "ports": [{"name": "http", "containerPort": 8080}],
                        "resources": {
                            "requests": {"cpu": "100m", "memory": "128Mi"},
                            "limits": {"cpu": "500m", "memory": "256Mi"},
                        },
                    }
                ],
            },
            "status": {
                "phase": phase,
                "podIP": pod_ip,
                "hostIP": host_ip,
                "conditions": [
                    {"type": "Ready", "status": "True" if phase == "Running" else "False"},
                    {"type": "ContainersReady", "status": "True" if phase == "Running" else "False"},
                ],
                "containerStatuses": [
                    {
                        "name": "app",
                        "ready": phase == "Running",
                        "restartCount": index % 5,
                        "image": image,
                    }
                ],
            },
        })
        rows.append({
            "cells": [name, ready, phase, restarts, age, pod_ip, node, "<none>", "<none>"],
            "object": {
                "kind": "PartialObjectMetadata",
                "apiVersion": "meta.k8s.io/v1",
                "metadata": {
                    "name": name,
                    "namespace": namespace,
                    "uid": uid,
                    "creationTimestamp": creation,
                    "labels": labels,
                },
            },
        })

    pod_list = {
        "apiVersion": "v1",
        "kind": "PodList",
        "metadata": {"resourceVersion": "1"},
        "items": pods,
    }
    table = {
        "apiVersion": "meta.k8s.io/v1",
        "kind": "Table",
        "metadata": {"resourceVersion": "1"},
        "columnDefinitions": [
            {"name": "Name", "type": "string", "format": "name", "description": "Pod name", "priority": 0},
            {"name": "Ready", "type": "string", "format": "", "description": "Ready containers", "priority": 0},
            {"name": "Status", "type": "string", "format": "", "description": "Pod phase", "priority": 0},
            {"name": "Restarts", "type": "string", "format": "", "description": "Restart count", "priority": 0},
            {"name": "Age", "type": "string", "format": "", "description": "Age", "priority": 0},
            {"name": "IP", "type": "string", "format": "", "description": "Pod IP", "priority": 1},
            {"name": "Node", "type": "string", "format": "", "description": "Node name", "priority": 1},
            {"name": "Nominated Node", "type": "string", "format": "", "description": "Nominated node", "priority": 1},
            {"name": "Readiness Gates", "type": "string", "format": "", "description": "Readiness gates", "priority": 1},
        ],
        "rows": rows,
    }
    return _json_bytes(pod_list), _json_bytes(table)


def _build_discovery_payloads() -> dict[str, bytes]:
    core_aggregated_resources = [
        {
            "resource": "pods",
            "responseKind": {"group": "", "version": "v1", "kind": "Pod"},
            "scope": "Namespaced",
            "singularResource": "pod",
            "shortNames": ["po"],
            "categories": ["all"],
            "verbs": ["create", "delete", "get", "list", "patch", "update", "watch"],
            "subresources": [
                {
                    "subresource": "status",
                    "responseKind": {"group": "", "version": "v1", "kind": "Pod"},
                    "verbs": ["get", "patch", "update"],
                },
                {"subresource": "log", "verbs": ["get"]},
            ],
        },
        {
            "resource": "namespaces",
            "responseKind": {"group": "", "version": "v1", "kind": "Namespace"},
            "scope": "Cluster",
            "singularResource": "namespace",
            "shortNames": ["ns"],
            "verbs": ["create", "delete", "get", "list", "patch", "update", "watch"],
        },
        {
            "resource": "configmaps",
            "responseKind": {"group": "", "version": "v1", "kind": "ConfigMap"},
            "scope": "Namespaced",
            "singularResource": "configmap",
            "shortNames": ["cm"],
            "verbs": ["create", "delete", "get", "list", "patch", "update", "watch"],
        },
        {
            "resource": "secrets",
            "responseKind": {"group": "", "version": "v1", "kind": "Secret"},
            "scope": "Namespaced",
            "singularResource": "secret",
            "verbs": ["create", "delete", "get", "list", "patch", "update", "watch"],
        },
        {
            "resource": "services",
            "responseKind": {"group": "", "version": "v1", "kind": "Service"},
            "scope": "Namespaced",
            "singularResource": "service",
            "shortNames": ["svc"],
            "categories": ["all"],
            "verbs": ["create", "delete", "get", "list", "patch", "update", "watch"],
        },
        {
            "resource": "serviceaccounts",
            "responseKind": {"group": "", "version": "v1", "kind": "ServiceAccount"},
            "scope": "Namespaced",
            "singularResource": "serviceaccount",
            "shortNames": ["sa"],
            "verbs": ["create", "delete", "get", "list", "patch", "update", "watch"],
        },
    ]
    apps_aggregated_resources = [
        {
            "resource": "deployments",
            "responseKind": {"group": "apps", "version": "v1", "kind": "Deployment"},
            "scope": "Namespaced",
            "singularResource": "deployment",
            "shortNames": ["deploy"],
            "categories": ["all"],
            "verbs": ["create", "delete", "get", "list", "patch", "update", "watch"],
            "subresources": [
                {"subresource": "scale", "verbs": ["get", "patch", "update"]},
                {"subresource": "status", "verbs": ["get", "patch", "update"]},
            ],
        },
    ]
    aggregated_api = {
        "apiVersion": "apidiscovery.k8s.io/v2",
        "kind": "APIGroupDiscoveryList",
        "metadata": {},
        "items": [
            {
                "metadata": {"name": ""},
                "versions": [{"version": "v1", "resources": core_aggregated_resources}],
            }
        ],
    }
    aggregated_apis = {
        "apiVersion": "apidiscovery.k8s.io/v2",
        "kind": "APIGroupDiscoveryList",
        "metadata": {},
        "items": [
            {
                "metadata": {"name": "apps"},
                "versions": [{"version": "v1", "resources": apps_aggregated_resources}],
            }
        ],
    }
    legacy_api = {
        "kind": "APIVersions",
        "apiVersion": "v1",
        "versions": ["v1"],
        "serverAddressByClientCIDRs": [],
    }
    legacy_apis = {
        "kind": "APIGroupList",
        "apiVersion": "v1",
        "groups": [
            {
                "name": "apps",
                "versions": [{"groupVersion": "apps/v1", "version": "v1"}],
                "preferredVersion": {"groupVersion": "apps/v1", "version": "v1"},
            }
        ],
    }
    verbs = ["create", "delete", "get", "list", "patch", "update", "watch"]
    legacy_core_v1 = {
        "kind": "APIResourceList",
        "apiVersion": "v1",
        "groupVersion": "v1",
        "resources": [
            {"name": "pods", "singularName": "pod", "namespaced": True, "kind": "Pod",
             "verbs": verbs, "shortNames": ["po"], "categories": ["all"]},
            {"name": "namespaces", "singularName": "namespace", "namespaced": False,
             "kind": "Namespace", "verbs": verbs, "shortNames": ["ns"]},
            {"name": "configmaps", "singularName": "configmap", "namespaced": True,
             "kind": "ConfigMap", "verbs": verbs, "shortNames": ["cm"]},
            {"name": "secrets", "singularName": "secret", "namespaced": True,
             "kind": "Secret", "verbs": verbs},
            {"name": "services", "singularName": "service", "namespaced": True,
             "kind": "Service", "verbs": verbs, "shortNames": ["svc"], "categories": ["all"]},
            {"name": "serviceaccounts", "singularName": "serviceaccount", "namespaced": True,
             "kind": "ServiceAccount", "verbs": verbs, "shortNames": ["sa"]},
        ],
    }
    legacy_apps_v1 = {
        "kind": "APIResourceList",
        "apiVersion": "v1",
        "groupVersion": "apps/v1",
        "resources": [
            {"name": "deployments", "singularName": "deployment", "namespaced": True,
             "kind": "Deployment", "verbs": verbs, "shortNames": ["deploy"], "categories": ["all"]},
        ],
    }
    version = {
        "major": "1",
        "minor": "37",
        "gitVersion": "v1.37.2",
        "gitCommit": "pod-bench-mock",
        "gitTreeState": "clean",
        "buildDate": "2026-01-01T00:00:00Z",
        "goVersion": "go1.24.0",
        "compiler": "gc",
        "platform": "linux/amd64",
    }
    not_found = {
        "kind": "Status",
        "apiVersion": "v1",
        "metadata": {},
        "status": "Failure",
        "message": "not found",
        "reason": "NotFound",
        "code": 404,
    }
    return {
        "aggregated_api": _json_bytes(aggregated_api),
        "aggregated_apis": _json_bytes(aggregated_apis),
        "legacy_api": _json_bytes(legacy_api),
        "legacy_apis": _json_bytes(legacy_apis),
        "legacy_core_v1": _json_bytes(legacy_core_v1),
        "legacy_apps_v1": _json_bytes(legacy_apps_v1),
        "version": _json_bytes(version),
        "not_found": _json_bytes(not_found),
    }


def _aggregated_discovery_content_type(accept: str) -> str | None:
    """Return matching aggregated discovery v2/v2beta1 Content-Type for *accept*."""
    for part in accept.split(","):
        segments = part.split(";")
        if segments[0].strip().lower() != "application/json":
            continue
        params: dict[str, str] = {}
        for segment in segments[1:]:
            if "=" in segment:
                key, value = segment.split("=", 1)
                params[key.strip().lower()] = value.strip().strip('"')
        if (
            params.get("g", "").lower() == "apidiscovery.k8s.io"
            and params.get("as", "").lower() == "apigroupdiscoverylist"
        ):
            version = params.get("v", "")
            if version.lower() in ("v2", "v2beta1"):
                return (
                    f"application/json;g=apidiscovery.k8s.io;"
                    f"v={version};as=APIGroupDiscoveryList"
                )
    return None


class _PodBenchHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    block_on_close = False


class PodBenchServer:
    """Loopback mock Kubernetes API server for the 10k-pod list benchmarks.

    Serves aggregated discovery v2 and legacy discovery fallback plus
    pre-built deterministic PodList and meta.k8s.io/v1 Table payloads.
    """

    def __init__(self, pod_count: int = DEFAULT_POD_COUNT) -> None:
        if pod_count < 1:
            raise BenchError("--pod-count must be >= 1")
        self.pod_count = pod_count
        self._pod_list_payload, self._table_payload = build_pod_list_payloads(pod_count)
        self._discovery = _build_discovery_payloads()
        self._httpd: _PodBenchHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self._port: int | None = None

    @property
    def port(self) -> int:
        if self._port is None:
            raise BenchError("pod bench server has not been started")
        return self._port

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    @property
    def payload_sizes(self) -> dict[str, int]:
        return {
            "pod_list_bytes": len(self._pod_list_payload),
            "table_bytes": len(self._table_payload),
        }

    def start(self) -> None:
        server = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"
            disable_nagle_algorithm = True

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def _respond(
                self,
                status: int,
                payload: bytes,
                *,
                head_only: bool = False,
                content_type: str = "application/json",
            ) -> None:
                self.send_response(status)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                if head_only:
                    return
                try:
                    self.wfile.write(payload)
                except (BrokenPipeError, ConnectionResetError):
                    pass

            def _dispatch(self, head_only: bool) -> None:
                path = urllib.parse.urlsplit(self.path).path.rstrip("/") or "/"
                accept = self.headers.get("Accept", "") or ""
                accept_lower = accept.lower()
                aggregated_content_type = _aggregated_discovery_content_type(accept)
                wants_aggregated = aggregated_content_type is not None
                wants_table = "as=table" in accept_lower
                if path == "/api":
                    payload = (
                        server._discovery["aggregated_api"]
                        if wants_aggregated
                        else server._discovery["legacy_api"]
                    )
                    self._respond(
                        200,
                        payload,
                        head_only=head_only,
                        content_type=aggregated_content_type or "application/json",
                    )
                    return
                if path == "/apis":
                    payload = (
                        server._discovery["aggregated_apis"]
                        if wants_aggregated
                        else server._discovery["legacy_apis"]
                    )
                    self._respond(
                        200,
                        payload,
                        head_only=head_only,
                        content_type=aggregated_content_type or "application/json",
                    )
                    return
                if path == "/api/v1":
                    self._respond(200, server._discovery["legacy_core_v1"], head_only=head_only)
                    return
                if path == "/apis/apps/v1":
                    self._respond(200, server._discovery["legacy_apps_v1"], head_only=head_only)
                    return
                if path == "/version":
                    self._respond(200, server._discovery["version"], head_only=head_only)
                    return
                if path == "/api/v1/pods" or (
                    path.startswith("/api/v1/namespaces/") and path.endswith("/pods")
                ):
                    payload = server._table_payload if wants_table else server._pod_list_payload
                    self._respond(200, payload, head_only=head_only)
                    return
                self._respond(404, server._discovery["not_found"], head_only=head_only)

            def do_GET(self) -> None:  # noqa: N802
                self._dispatch(False)

            def do_HEAD(self) -> None:  # noqa: N802
                self._dispatch(True)

        httpd = _PodBenchHTTPServer(("127.0.0.1", 0), Handler)
        self._httpd = httpd
        self._port = int(httpd.server_address[1])
        self._thread = threading.Thread(
            target=httpd.serve_forever,
            kwargs={"poll_interval": 0.02},
            name="pod-bench-apiserver",
            daemon=True,
        )
        self._thread.start()

    def stop(self) -> None:
        httpd, self._httpd = self._httpd, None
        thread, self._thread = self._thread, None
        self._port = None
        if httpd is not None:
            httpd.shutdown()
            httpd.server_close()
        if thread is not None:
            thread.join(timeout=5)

    def __enter__(self) -> "PodBenchServer":
        self.start()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.stop()


def _kubeconfig_text(base_url: str) -> str:
    return (
        "apiVersion: v1\n"
        "kind: Config\n"
        "current-context: bench\n"
        "clusters:\n"
        "- name: bench\n"
        "  cluster:\n"
        f"    server: {base_url}\n"
        "contexts:\n"
        "- name: bench\n"
        "  context:\n"
        "    cluster: bench\n"
        "    user: bench\n"
        "    namespace: default\n"
        "users:\n"
        "- name: bench\n"
        "  user:\n"
        "    token: bench-token\n"
    )


def _list_workload_env(kubeconfig: Path) -> dict[str, str]:
    env = offline_env()
    env["KUBECONFIG"] = str(kubeconfig)
    env["NO_COLOR"] = "1"
    for key in (
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "http_proxy",
        "https_proxy",
        "all_proxy",
        "KUBERNETES_SERVICE_HOST",
        "KUBERNETES_SERVICE_PORT",
    ):
        env.pop(key, None)
    env["NO_PROXY"] = "127.0.0.1,localhost"
    env["no_proxy"] = "127.0.0.1,localhost"
    return env


def build_list_workloads(
    binary: str,
    kubeconfig: Path,
    cache_dir: Path,
    list_iterations: int,
    pod_count: int,
) -> list[Workload]:
    env = _list_workload_env(kubeconfig)
    prefix = ("--kubeconfig", str(kubeconfig), "--cache-dir", str(cache_dir))
    display_prefix = ("--kubeconfig", "<temp-kubeconfig>", "--cache-dir", "<temp-cache-dir>")
    jsonpath_arg = f"jsonpath={POD_BENCH_JSONPATH_EXPRESSION}"
    return [
        Workload(
            name="list_10k_jsonpath",
            argv=(binary, *prefix, "get", "pods", "-A", "-o", jsonpath_arg, "--request-timeout=30s"),
            display_argv=(
                binary,
                *display_prefix,
                "get",
                "pods",
                "-A",
                "-o",
                jsonpath_arg,
                "--request-timeout=30s",
            ),
            iterations=list_iterations,
            env=env,
            expected_stdout_lines=pod_count,
        ),
        Workload(
            name="list_10k_wide",
            argv=(binary, *prefix, "get", "pods", "-A", "-o", "wide", "--request-timeout=30s"),
            display_argv=(
                binary,
                *display_prefix,
                "get",
                "pods",
                "-A",
                "-o",
                "wide",
                "--request-timeout=30s",
            ),
            iterations=list_iterations,
            env=env,
            expected_stdout_lines=pod_count + 1,
        ),
    ]


def _first_line(text: str, limit: int = 240) -> str:
    for line in text.splitlines():
        stripped = line.strip()
        if stripped:
            return stripped[:limit]
    return ""


def _unsupported_record(
    workload: Workload, result: ChildResult
) -> dict[str, Any]:
    detail = _first_line(result.stderr) or _first_line(result.stdout) or "non-zero exit"
    return {
        "supported": False,
        "command": list(workload.display_argv),
        "iterations": 0,
        "exit_code": result.exit_code,
        "min_ms": None,
        "p50_ms": None,
        "p95_ms": None,
        "peak_rss_kib": None,
        "error": detail,
    }


def _validate_stdout_lines(workload: Workload, result: ChildResult) -> None:
    expected = workload.expected_stdout_lines
    if expected is None:
        return
    actual = len(result.stdout.splitlines())
    if actual != expected:
        raise BenchError(
            f"benchmark {workload.name!r} produced {actual} stdout lines "
            f"(expected {expected})"
        )


def _measure_workload(
    workload: Workload,
    default_env: dict[str, str],
    iterations: int,
) -> dict[str, Any]:
    env = workload.env if workload.env is not None else default_env
    effective_iterations = workload.iterations if workload.iterations is not None else iterations
    probe = run_child_measured(workload.argv, env)
    if probe.exit_code != 0:
        if workload.optional:
            return _unsupported_record(workload, probe)
        detail = _first_line(probe.stderr) or _first_line(probe.stdout)
        raise BenchError(
            f"benchmark {workload.name!r} failed during probe "
            f"(exit {probe.exit_code}): {detail}"
        )
    _validate_stdout_lines(workload, probe)

    samples_ms: list[float] = []
    peak_rss = 0
    for _ in range(effective_iterations):
        result = run_child_measured(workload.argv, env)
        if result.exit_code != 0:
            if workload.optional:
                return _unsupported_record(workload, result)
            detail = _first_line(result.stderr) or _first_line(result.stdout)
            raise BenchError(
                f"benchmark {workload.name!r} failed "
                f"(exit {result.exit_code}): {detail}"
            )
        _validate_stdout_lines(workload, result)
        samples_ms.append(result.elapsed_ms)
        peak_rss = max(peak_rss, result.peak_rss_kib)

    return {
        "supported": True,
        "command": list(workload.display_argv),
        "iterations": effective_iterations,
        "exit_code": 0,
        "min_ms": round(min(samples_ms), 3),
        "p50_ms": round(percentile(samples_ms, 50), 3),
        "p95_ms": round(percentile(samples_ms, 95), 3),
        "peak_rss_kib": peak_rss,
    }


def collect_binary_metadata(binary: str, env: dict[str, str]) -> dict[str, Any]:
    bin_path = Path(binary)
    if not bin_path.exists():
        raise BenchError(f"binary not found: {binary}")
    resolved = os.path.realpath(binary)
    if not os.path.isfile(resolved):
        raise BenchError(f"binary is not a regular file: {binary}")
    size_bytes = os.path.getsize(resolved)

    version = run_child_measured((binary, "version", "--client"), env)
    if version.exit_code != 0:
        detail = _first_line(version.stderr) or _first_line(version.stdout)
        raise BenchError(
            f"binary version probe failed (exit {version.exit_code}): {detail}"
        )
    return {
        "bin_path": binary,
        "resolved_realpath": resolved,
        "binary_size_bytes": int(size_bytes),
        "version_stdout": version.stdout.strip(),
    }


def build_workloads(binary: str, kustomize_dir: Path, fixture_kind: str) -> list[Workload]:
    kustomize_label = (
        "<kustomize-dir>" if fixture_kind == "external" else "<builtin-synthetic-fixture>"
    )
    return [
        Workload(
            name="cold_version_client",
            argv=(binary, "version", "--client"),
            display_argv=(binary, "version", "--client"),
        ),
        Workload(
            name="cold_help",
            argv=(binary, "--help"),
            display_argv=(binary, "--help"),
        ),
        Workload(
            name="cold_complete",
            argv=(binary, "__complete", "get"),
            display_argv=(binary, "__complete", "get"),
            optional=True,
        ),
        Workload(
            name="kustomize_build",
            argv=(binary, "kustomize", str(kustomize_dir)),
            display_argv=(binary, "kustomize", kustomize_label),
            optional=True,
        ),
    ]


def run_benchmarks(
    binary: str,
    iterations: int,
    kustomize_dir: str | None = None,
    list_iterations: int | None = None,
    pod_count: int = DEFAULT_POD_COUNT,
) -> dict[str, Any]:
    if iterations < 1:
        raise BenchError("--iterations must be >= 1")
    if list_iterations is None:
        list_iterations = min(iterations, DEFAULT_LIST_ITERATIONS)
    if list_iterations < 1:
        raise BenchError("--list-iterations must be >= 1")
    if pod_count < 1:
        raise BenchError("--pod-count must be >= 1")
    env = offline_env()
    binary_meta = collect_binary_metadata(binary, env)

    temp_root: tempfile.TemporaryDirectory[str] | None = None
    pod_root: tempfile.TemporaryDirectory[str] | None = None
    pod_server: PodBenchServer | None = None
    try:
        if kustomize_dir is not None:
            external = Path(kustomize_dir)
            if not external.is_dir():
                raise BenchError(f"--kustomize-dir is not a directory: {kustomize_dir}")
            fixture_path = external
            fixture_kind = "external"
        else:
            temp_root = tempfile.TemporaryDirectory(prefix="kctl-bench-kustomize-")
            fixture_path = create_synthetic_kustomize_fixture(Path(temp_root.name))
            fixture_kind = "synthetic"

        pod_root = tempfile.TemporaryDirectory(prefix="kctl-bench-pods-")
        pod_path = Path(pod_root.name)
        pod_server = PodBenchServer(pod_count)
        pod_server.start()
        kubeconfig_path = pod_path / "kubeconfig"
        kubeconfig_path.write_text(_kubeconfig_text(pod_server.base_url), encoding="utf-8")
        cache_dir = pod_path / "cache"
        cache_dir.mkdir(parents=True, exist_ok=True)

        workloads = build_workloads(binary, fixture_path, fixture_kind)
        workloads.extend(
            build_list_workloads(
                binary, kubeconfig_path, cache_dir, list_iterations, pod_count
            )
        )
        benchmarks: dict[str, Any] = {}
        for workload in workloads:
            benchmarks[workload.name] = _measure_workload(workload, env, iterations)
    finally:
        if pod_server is not None:
            pod_server.stop()
        if pod_root is not None:
            pod_root.cleanup()
        if temp_root is not None:
            temp_root.cleanup()

    return {
        "schema_version": SCHEMA_VERSION,
        "timestamp_utc": _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "host": socket.gethostname(),
        "binary": binary_meta,
        "benchmarks": benchmarks,
    }


def dumps_report(report: dict[str, Any]) -> str:
    """Serialize a report deterministically (sorted keys, fixed indentation)."""
    return json.dumps(report, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def _safe_ratio(numerator: Any, denominator: Any) -> float | None:
    if numerator is None or denominator is None:
        return None
    try:
        num = float(numerator)
        den = float(denominator)
    except (TypeError, ValueError):
        return None
    if den == 0:
        return None
    value = num / den
    if value != value or value in (float("inf"), float("-inf")):
        return None
    return round(value, 4)


def _validate_report(doc: Any, label: str) -> dict[str, Any]:
    if not isinstance(doc, dict):
        raise BenchError(f"{label} report is not a JSON object")
    version = doc.get("schema_version")
    if version != SCHEMA_VERSION:
        raise BenchError(
            f"{label} report has unsupported schema_version {version!r} "
            f"(expected {SCHEMA_VERSION})"
        )
    if not isinstance(doc.get("binary"), dict) or not isinstance(doc.get("benchmarks"), dict):
        raise BenchError(f"{label} report is missing 'binary' or 'benchmarks'")
    return doc


def compute_diff(baseline: dict[str, Any], candidate: dict[str, Any]) -> dict[str, Any]:
    baseline = _validate_report(baseline, "baseline")
    candidate = _validate_report(candidate, "candidate")

    base_bin = baseline["binary"]
    cand_bin = candidate["binary"]
    base_bytes = base_bin.get("binary_size_bytes")
    cand_bytes = cand_bin.get("binary_size_bytes")

    base_benches = baseline["benchmarks"]
    cand_benches = candidate["benchmarks"]
    names = list(base_benches.keys())
    for name in cand_benches:
        if name not in names:
            names.append(name)

    benchmarks_diff: dict[str, Any] = {}
    for name in names:
        base_rec = base_benches.get(name) or {}
        cand_rec = cand_benches.get(name) or {}
        base_supported = bool(base_rec.get("supported"))
        cand_supported = bool(cand_rec.get("supported"))
        both_supported = base_supported and cand_supported

        base_p50 = base_rec.get("p50_ms")
        cand_p50 = cand_rec.get("p50_ms")
        base_rss = base_rec.get("peak_rss_kib")
        cand_rss = cand_rec.get("peak_rss_kib")

        if both_supported:
            status = "ok"
            speedup = _safe_ratio(base_p50, cand_p50)
            rss_ratio = _safe_ratio(base_rss, cand_rss)
        elif not base_supported and not cand_supported:
            status = "unsupported_both"
            speedup = None
            rss_ratio = None
        elif not cand_supported:
            status = "candidate_unsupported"
            speedup = None
            rss_ratio = None
        else:
            status = "baseline_unsupported"
            speedup = None
            rss_ratio = None

        benchmarks_diff[name] = {
            "status": status,
            "baseline_supported": base_supported,
            "candidate_supported": cand_supported,
            "baseline_p50_ms": base_p50 if base_supported else None,
            "candidate_p50_ms": cand_p50 if cand_supported else None,
            "speedup_ratio": speedup,
            "baseline_peak_rss_kib": base_rss if base_supported else None,
            "candidate_peak_rss_kib": cand_rss if cand_supported else None,
            "peak_rss_ratio": rss_ratio,
        }

    def _bin_summary(bin_doc: dict[str, Any]) -> dict[str, Any]:
        return {
            "bin_path": bin_doc.get("bin_path"),
            "resolved_realpath": bin_doc.get("resolved_realpath"),
            "binary_size_bytes": bin_doc.get("binary_size_bytes"),
            "version_stdout": bin_doc.get("version_stdout"),
        }

    return {
        "schema_version": SCHEMA_VERSION,
        "baseline": _bin_summary(base_bin),
        "candidate": _bin_summary(cand_bin),
        "binary_size_ratio": _safe_ratio(base_bytes, cand_bytes),
        "benchmarks": benchmarks_diff,
    }


def _fmt_num(value: Any, digits: int = 2) -> str:
    if value is None:
        return "n/a"
    return f"{float(value):.{digits}f}"


def _fmt_int(value: Any) -> str:
    if value is None:
        return "n/a"
    return f"{int(value):,}"


def format_diff_table(diff: dict[str, Any]) -> str:
    lines: list[str] = []
    base = diff["baseline"]
    cand = diff["candidate"]
    lines.append("Binary summary (ratios are baseline / candidate):")
    lines.append(
        f"  baseline : {base.get('bin_path')} ({_fmt_int(base.get('binary_size_bytes'))} B)"
    )
    lines.append(
        f"  candidate: {cand.get('bin_path')} ({_fmt_int(cand.get('binary_size_bytes'))} B)"
    )
    size_ratio = diff.get("binary_size_ratio")
    size_ratio_text = "n/a" if size_ratio is None else f"{size_ratio:.3f}x"
    lines.append(f"  binary_size_ratio: {size_ratio_text}")
    lines.append("")
    header = (
        f"{'workload':<22} {'base_p50_ms':>12} {'cand_p50_ms':>12} "
        f"{'speedup':>9} {'base_rss_kib':>13} {'cand_rss_kib':>13} "
        f"{'rss_ratio':>10}  status"
    )
    lines.append(header)
    lines.append("-" * len(header))
    for name, rec in diff["benchmarks"].items():
        speedup = rec.get("speedup_ratio")
        rss_ratio = rec.get("peak_rss_ratio")
        speedup_text = "n/a" if speedup is None else f"{speedup:.3f}x"
        rss_text = "n/a" if rss_ratio is None else f"{rss_ratio:.3f}x"
        lines.append(
            f"{name:<22} {_fmt_num(rec.get('baseline_p50_ms'), 3):>12} "
            f"{_fmt_num(rec.get('candidate_p50_ms'), 3):>12} "
            f"{speedup_text:>9} "
            f"{_fmt_int(rec.get('baseline_peak_rss_kib')):>13} "
            f"{_fmt_int(rec.get('candidate_peak_rss_kib')):>13} "
            f"{rss_text:>10}  {rec.get('status', 'n/a')}"
        )
    lines.append("")
    lines.append("speedup > 1x: candidate faster; RSS/size ratio > 1x: candidate smaller.")
    return "\n".join(lines)


def compute_gate_check(
    baseline: dict[str, Any], candidate: dict[str, Any]
) -> dict[str, Any]:
    """Evaluate Phase-4 gate-perf-alloc budgets against baseline/candidate reports."""
    baseline_doc = _validate_report(baseline, "baseline")
    candidate_doc = _validate_report(candidate, "candidate")
    diff = compute_diff(baseline_doc, candidate_doc)
    criteria: list[dict[str, Any]] = []

    def record(
        name: str,
        actual: Any,
        budget: float,
        comparison: str,
        unit: str,
        detail: str | None = None,
    ) -> None:
        value: float | None
        if actual is None:
            value = None
        else:
            try:
                value = float(actual)
            except (TypeError, ValueError):
                value = None
        if value is not None and value != value:
            value = None
        if value is None:
            passed = False
        elif comparison == "<=":
            passed = value <= budget
        else:
            passed = value >= budget
        criteria.append({
            "name": name,
            "actual": value,
            "budget": budget,
            "comparison": comparison,
            "unit": unit,
            "passed": passed,
            "detail": detail,
        })

    cand_benches = candidate_doc["benchmarks"]
    for name in ("cold_version_client", "cold_complete"):
        rec = cand_benches.get(name) or {}
        supported = bool(rec.get("supported"))
        actual = rec.get("p50_ms") if supported else None
        detail = None
        if not supported:
            detail = "missing" if name not in cand_benches else "candidate_unsupported"
        elif actual is None:
            detail = "missing p50_ms"
        record(f"{name}.p50_ms", actual, GATE_MAX_COLD_P50_MS, "<=", "ms", detail)

    for name in ("kustomize_build", "list_10k_jsonpath", "list_10k_wide"):
        rec = diff["benchmarks"].get(name) or {}
        status = rec.get("status")
        detail = None if status == "ok" else str(status)
        min_speedup = (
            GATE_MIN_KUSTOMIZE_SPEEDUP if name == "kustomize_build" else GATE_MIN_LIST_SPEEDUP
        )
        record(f"{name}.speedup", rec.get("speedup_ratio"), min_speedup, ">=", "x", detail)
        record(
            f"{name}.rss_ratio",
            rec.get("peak_rss_ratio"),
            GATE_MIN_RSS_RATIO,
            ">=",
            "x",
            detail,
        )

    size = (candidate_doc.get("binary") or {}).get("binary_size_bytes")
    record(
        "binary.binary_size_bytes",
        size,
        float(GATE_MAX_BINARY_SIZE_BYTES),
        "<=",
        "bytes",
    )
    passed = all(item["passed"] for item in criteria)
    return {
        "schema_version": SCHEMA_VERSION,
        "passed": passed,
        "criteria": criteria,
    }


def _fmt_gate_actual(criterion: dict[str, Any]) -> str:
    actual = criterion.get("actual")
    if actual is None:
        return "n/a"
    value = float(actual)
    unit = criterion.get("unit")
    if unit == "ms":
        return f"{value:.3f} ms"
    if unit == "x":
        return f"{value:.3f}x"
    if unit == "bytes":
        return f"{int(value):,} B ({value / (1024 * 1024):.2f} MiB)"
    return f"{value:.3f} {unit}"


def _fmt_gate_budget(criterion: dict[str, Any]) -> str:
    value = float(criterion["budget"])
    unit = criterion.get("unit")
    if unit == "ms":
        text = f"{value:.3f} ms"
    elif unit == "x":
        text = f"{value:.3f}x"
    elif unit == "bytes":
        text = f"{int(value):,} B ({value / (1024 * 1024):.2f} MiB)"
    else:
        text = f"{value:.3f} {unit}"
    return f"{criterion.get('comparison', '<=')} {text}"


def format_gate_table(result: dict[str, Any]) -> str:
    criteria = result["criteria"]
    verdict = "PASS" if result.get("passed") else "FAIL"
    header = f"{'criterion':<34} {'actual':>24} {'budget':>30}  result"
    lines = [
        f"gate-perf-alloc Phase-4 qualification: {verdict}",
        header,
        "-" * len(header),
    ]
    for criterion in criteria:
        lines.append(
            f"{criterion['name']:<34} "
            f"{_fmt_gate_actual(criterion):>24} "
            f"{_fmt_gate_budget(criterion):>30}  "
            f"{'PASS' if criterion.get('passed') else 'FAIL'}"
        )
    failed = [item["name"] for item in criteria if not item.get("passed")]
    if failed:
        lines.append("")
        lines.append("failed criteria: " + ", ".join(failed))
    return "\n".join(lines)


def _load_json(path: str) -> dict[str, Any]:
    try:
        with open(path, "r", encoding="utf-8") as handle:
            doc = json.load(handle)
    except OSError as exc:
        raise BenchError(f"cannot read {path}: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise BenchError(f"invalid JSON in {path}: {exc}") from exc
    if not isinstance(doc, dict):
        raise BenchError(f"report in {path} is not a JSON object")
    return doc


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="bench.py",
        description="Offline Go kubectl vs Rust kctl benchmark harness",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    run_parser = sub.add_parser("run", help="run offline client benchmarks")
    run_parser.add_argument("--bin", required=True, help="path to kubectl or kctl binary")
    run_parser.add_argument("--out", required=True, help="output JSON report path")
    run_parser.add_argument(
        "--iterations",
        type=int,
        default=DEFAULT_ITERATIONS,
        help=f"measured iterations per workload (default {DEFAULT_ITERATIONS})",
    )
    run_parser.add_argument(
        "--kustomize-dir",
        default=None,
        help="external Kustomize root; defaults to built-in synthetic fixture",
    )
    run_parser.add_argument(
        "--list-iterations",
        type=int,
        default=None,
        help=(
            "measured iterations for 10k-pod list workloads "
            f"(default min(iterations, {DEFAULT_LIST_ITERATIONS}))"
        ),
    )
    run_parser.add_argument(
        "--pod-count",
        type=int,
        default=DEFAULT_POD_COUNT,
        help=f"number of synthetic pods served by list benchmarks (default {DEFAULT_POD_COUNT})",
    )

    diff_parser = sub.add_parser("diff", help="compare baseline and candidate reports")
    diff_parser.add_argument("baseline", help="baseline report JSON")
    diff_parser.add_argument("candidate", help="candidate report JSON")
    diff_parser.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="emit machine-readable JSON instead of a table",
    )

    gate_parser = sub.add_parser(
        "gate-check", help="enforce Phase-4 gate-perf-alloc quantitative budgets"
    )
    gate_parser.add_argument("--baseline", required=True, help="baseline report JSON")
    gate_parser.add_argument("--candidate", required=True, help="candidate report JSON")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "run":
            report = run_benchmarks(
                args.bin,
                args.iterations,
                args.kustomize_dir,
                args.list_iterations,
                args.pod_count,
            )
            out_path = Path(args.out)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(dumps_report(report), encoding="utf-8")
            supported = sum(1 for b in report["benchmarks"].values() if b.get("supported"))
            unsupported = len(report["benchmarks"]) - supported
            print(
                f"Wrote benchmark report to {out_path} "
                f"({supported} supported, {unsupported} unsupported)"
            )
            return 0
        if args.command == "diff":
            baseline = _load_json(args.baseline)
            candidate = _load_json(args.candidate)
            diff = compute_diff(baseline, candidate)
            if args.as_json:
                print(json.dumps(diff, indent=2, sort_keys=True))
            else:
                print(format_diff_table(diff))
            return 0
        if args.command == "gate-check":
            baseline = _load_json(args.baseline)
            candidate = _load_json(args.candidate)
            result = compute_gate_check(baseline, candidate)
            print(format_gate_table(result))
            return 0 if result["passed"] else 1
    except BenchError as exc:
        print(f"bench.py: error: {exc}", file=sys.stderr)
        return 2
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
