#!/usr/bin/env python3
"""Phase-1 test-gate `test-kubectl-crud`: live unmodified `kubectl`
(v1.36 / v1.37 / v1.38 skew matrix) CRUD, selector, chunked pagination,
cascade/grace-period deletion, strict field validation, RBAC, and built-in
admission verification against `rk-apiserver`.

Verifies every exit criterion of `test-kubectl-crud`:
  1. Core CRUD lifecycle (`create`, `get`, `list`, `replace`, `delete`) across
     `Namespace`, `ConfigMap`, `Secret`, `Service`, `Pod`, `Deployment`, and
     `ServiceAccount` (both imperative and `-f -`), plus `-o yaml`, `-o json`,
     `-o wide`, `-o name`, `-o jsonpath='{...}'` (nested + range), and
     `-o custom-columns=...`.
  2. `replace -f` optimistic concurrency (matching RV succeeds + bumps RV;
     stale RV fails with `409 Conflict`) and `replace --force`.
  3. Error semantics (`409 AlreadyExists`, `404 NotFound`, `--ignore-not-found`)
     and `--dry-run=server` (create & delete without mutating storage).
  4. Label selectors (`-l` equality, inequality, `in`, `notin`, existence,
     non-existence, combined), field selectors (`--field-selector` for
     `metadata.name`, `metadata.namespace`, `spec.nodeName`, `status.phase`,
     plus unsupported field `400 BadRequest`), and `-A` / `--all-namespaces`.
  5. Chunked list pagination (`--chunk-size=5` over 27 objects) asserting zero
     drops/duplicates AND server-side `/requests` proof of multiple `limit=5` +
     `continue=...` HTTP requests, plus invalid `continue` (`400 BadRequest`)
     and compacted `continue` (`410 Gone` / `Expired`).
  6. `delete --cascade=background|foreground|orphan`, `--grace-period=0`,
     `--grace-period=30` (on a scheduled Pod with finalizer verifying
     `deletionGracePeriodSeconds` and grace-period shortening), and finalizer
     lifecycle.
  7. Strict field validation (`--validate=strict` default & explicit rejecting
     unknown top-level/nested fields, duplicate keys, and wrong types with
     `400 BadRequest`; `--validate=warn` succeeding and emitting `Warning: 299`;
     `--validate=ignore` succeeding silently).
  8. Real mTLS RBAC enforcement (restricted non-admin kubeconfig `rustkube-reader`
     denied before binding, allowed `get`/`list` after Role+RoleBinding, and
     denied `403 Forbidden` on `create`/`delete`) and built-in admission
     (`NamespaceLifecycle` rejecting create in missing/terminating namespaces
     and delete of immortal `default`, plus `ServiceAccount` admission on Pods).
"""

from __future__ import annotations

import argparse
import base64
import http.client
import json
import os
import select
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from urllib.parse import parse_qs, quote, urlsplit

REPO_ROOT = Path(__file__).resolve().parents[2]
SKEW_DIR = REPO_ROOT / "tools" / "kubectl-skew-harness"

sys.path.insert(0, str(SKEW_DIR))
from skewharness import install as skew_install  # noqa: E402
from skewharness.cli import (  # noqa: E402
    Interrupted,
    RunOwner,
    SignalGuard,
    _server_facts,
    base_env,
    execute_plan,
    overall_status,
    render_table,
)
from skewharness.groups import GROUPS  # noqa: E402
from skewharness.kube import KubeClient  # noqa: E402
from skewharness.util import (  # noqa: E402
    kill_children,
    kill_process_group,
    run_in_group,
)

DEFAULT_STARTUP_TIMEOUT_S = 30.0
HOLD_FINALIZER = "crud.rustkube.dev/hold"


def expect(cond: object, msg: object = "assertion failed") -> None:
    """Always-on check that cannot be stripped by `python3 -O` / `PYTHONOPTIMIZE`."""
    if not cond:
        raise AssertionError(str(msg))


class HarnessServer:
    """Manages a live `rk-apiserver` (`client_go_harness`) subprocess with
    real mTLS authn, RBAC authz, and built-in admission enabled."""

    def __init__(
        self,
        binary: Path,
        workdir: Path,
        guard: SignalGuard,
        startup_timeout: float = DEFAULT_STARTUP_TIMEOUT_S,
    ) -> None:
        self.binary = binary
        self.workdir = workdir
        self.guard = guard
        self.startup_timeout = startup_timeout
        self.kubeconfig = workdir / "admin.kubeconfig"
        self.readonly_kubeconfig = workdir / "reader.kubeconfig"
        self.proc: subprocess.Popen[bytes] | None = None
        self.pgid: int | None = None
        self.url = ""
        self.admin_url = ""

    def _read_ready_line(self, proc: subprocess.Popen[bytes]) -> str:
        if proc.stdout is None:
            raise RuntimeError("harness stdout pipe is unavailable")
        fd = proc.stdout.fileno()
        deadline = time.monotonic() + self.startup_timeout
        buf = bytearray()
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError(
                    f"harness did not emit READY within {self.startup_timeout:.1f}s "
                    f"(partial stdout={bytes(buf)!r})"
                )
            ready, _, _ = select.select([fd], [], [], remaining)
            if not ready:
                raise TimeoutError(
                    f"harness did not emit READY within {self.startup_timeout:.1f}s "
                    f"(partial stdout={bytes(buf)!r})"
                )
            chunk = os.read(fd, 4096)
            if not chunk:
                break
            nl = chunk.find(b"\n")
            if nl != -1:
                buf.extend(chunk[: nl + 1])
                break
            buf.extend(chunk)
        return buf.decode("utf-8", errors="replace")

    @staticmethod
    def _drain_stderr(proc: subprocess.Popen[bytes], timeout: float = 0.5) -> str:
        if proc.stderr is None:
            return ""
        fd = proc.stderr.fileno()
        deadline = time.monotonic() + timeout
        chunks: list[bytes] = []
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            ready, _, _ = select.select([fd], [], [], remaining)
            if not ready:
                break
            data = os.read(fd, 4096)
            if not data:
                break
            chunks.append(data)
        return b"".join(chunks).decode("utf-8", errors="replace")

    def _cleanup(self, *, graceful: bool) -> None:
        with self.guard.deferred():
            proc = self.proc
            pgid = self.pgid
            if proc is None:
                return
            try:
                if graceful and self.guard.received is None and self.admin_url and proc.poll() is None:
                    try:
                        self.admin_request("POST", "/shutdown")
                        proc.wait(timeout=10)
                    except Exception:  # noqa: BLE001 - fall back to hard kill
                        pass
                elif proc.poll() is None and pgid is not None:
                    try:
                        os.killpg(pgid, signal.SIGTERM)
                    except (ProcessLookupError, PermissionError):
                        pass
                    try:
                        proc.wait(timeout=2)
                    except subprocess.TimeoutExpired:
                        pass
                if pgid is not None:
                    try:
                        os.killpg(pgid, signal.SIGKILL)
                    except (ProcessLookupError, PermissionError):
                        pass
                else:
                    kill_process_group(proc, signal.SIGKILL)
                if proc.poll() is None:
                    try:
                        proc.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        pass
            finally:
                for pipe in (proc.stdout, proc.stderr):
                    if pipe is not None:
                        try:
                            pipe.close()
                        except OSError:
                            pass
                self.proc = None
                self.pgid = None

    def __enter__(self) -> HarnessServer:
        try:
            with self.guard.deferred():
                proc = subprocess.Popen(
                    [
                        str(self.binary),
                        "--kubeconfig",
                        str(self.kubeconfig),
                        "--readonly-kubeconfig",
                        str(self.readonly_kubeconfig),
                        "--enable-rbac",
                        "--enable-admission",
                    ],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    bufsize=0,
                    start_new_session=True,
                )
                self.proc = proc
                self.pgid = proc.pid
            line = self._read_ready_line(self.proc)
            if not line.startswith("READY "):
                stderr = self._drain_stderr(self.proc)
                raise RuntimeError(f"harness failed to start: stdout={line!r} stderr={stderr!r}")
            info = json.loads(line.split("READY ", 1)[1])
            if (
                not isinstance(info, dict)
                or not info.get("url")
                or not info.get("admin_url")
                or not info.get("readonly_kubeconfig")
            ):
                raise RuntimeError(f"malformed READY payload: {info!r}")
            self.url = str(info["url"])
            self.admin_url = str(info["admin_url"])
            return self
        except BaseException:
            self._cleanup(graceful=False)
            raise

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self._cleanup(graceful=exc_type is None and self.guard.received is None)

    def admin_request(self, method: str, path: str) -> dict | list:
        u = urlsplit(self.admin_url)
        conn = http.client.HTTPConnection(u.hostname, u.port, timeout=15)
        try:
            conn.request(method, path)
            resp = conn.getresponse()
            raw = resp.read().decode("utf-8")
            if resp.status != 200:
                raise RuntimeError(f"admin {method} {path} returned {resp.status}: {raw}")
            return json.loads(raw)
        finally:
            conn.close()

    def clear_requests(self) -> None:
        self.admin_request("DELETE", "/requests")

    def get_requests(self) -> list[dict]:
        data = self.admin_request("GET", "/requests")
        expect(isinstance(data, list), f"expected request log list, got {type(data).__name__}")
        return data

    def sync_rbac(self) -> dict:
        data = self.admin_request("POST", "/rbac/sync")
        expect(isinstance(data, dict), f"expected rbac sync dict, got {type(data).__name__}")
        return data

    def compact(self) -> dict:
        data = self.admin_request("POST", "/compact")
        expect(isinstance(data, dict), f"expected compact dict, got {type(data).__name__}")
        return data


def _cm(
    name: str,
    data: dict[str, str] | None = None,
    *,
    namespace: str | None = None,
    labels: dict[str, str] | None = None,
    finalizers: list[str] | None = None,
    resource_version: str | None = None,
) -> dict:
    meta: dict = {"name": name}
    if namespace is not None:
        meta["namespace"] = namespace
    if labels is not None:
        meta["labels"] = labels
    if finalizers is not None:
        meta["finalizers"] = finalizers
    if resource_version is not None:
        meta["resourceVersion"] = resource_version
    doc: dict = {"apiVersion": "v1", "kind": "ConfigMap", "metadata": meta}
    if data is not None:
        doc["data"] = data
    return doc


def _pod(
    name: str,
    *,
    namespace: str | None = None,
    labels: dict[str, str] | None = None,
    node_name: str | None = None,
    finalizers: list[str] | None = None,
    image: str = "registry.k8s.io/pause:3.10.1",
) -> dict:
    meta: dict = {"name": name}
    if namespace is not None:
        meta["namespace"] = namespace
    if labels is not None:
        meta["labels"] = labels
    if finalizers is not None:
        meta["finalizers"] = finalizers
    spec: dict = {
        "containers": [{"name": "app", "image": image}],
    }
    if node_name is not None:
        spec["nodeName"] = node_name
    return {"apiVersion": "v1", "kind": "Pod", "metadata": meta, "spec": spec}


def _deployment(name: str, *, namespace: str | None = None, replicas: int = 2) -> dict:
    meta: dict = {"name": name, "labels": {"app": name}}
    if namespace is not None:
        meta["namespace"] = namespace
    return {
        "apiVersion": "apps/v1",
        "kind": "Deployment",
        "metadata": meta,
        "spec": {
            "replicas": replicas,
            "selector": {"matchLabels": {"app": name}},
            "template": {
                "metadata": {"labels": {"app": name}},
                "spec": {
                    "containers": [
                        {"name": "web", "image": "nginx:1.27-alpine", "ports": [{"containerPort": 80}]}
                    ]
                },
            },
        },
    }


def _service(name: str, *, namespace: str | None = None) -> dict:
    meta: dict = {"name": name, "labels": {"app": name}}
    if namespace is not None:
        meta["namespace"] = namespace
    return {
        "apiVersion": "v1",
        "kind": "Service",
        "metadata": meta,
        "spec": {
            "selector": {"app": name},
            "ports": [{"name": "http", "port": 80, "targetPort": 8080}],
        },
    }


class Runner:
    """Executes the full CRUD verification suite for one pinned kubectl slot."""

    def __init__(self, server: HarnessServer, slot: str, version: str, kubectl: Path, workdir: Path) -> None:
        self.server = server
        self.slot = slot
        self.version = version
        self.kubectl = kubectl
        self.slug = slot.replace(".", "-")
        self.ns = f"crud-{self.slug}"
        self.ns_b = f"crud-{self.slug}-b"
        self.workdir = workdir / f"kubectl-{slot}"
        self.workdir.mkdir(parents=True, exist_ok=True)
        self.shared_cache = self.workdir / "disco-cache"
        self.shared_cache.mkdir(parents=True, exist_ok=True)
        self.ro_cache = self.workdir / "ro-disco-cache"
        self.ro_cache.mkdir(parents=True, exist_ok=True)
        self.client = KubeClient(
            kubectl,
            server.kubeconfig,
            self.workdir,
            env=self._env(self.workdir / "client-home", server.kubeconfig),
        )
        self.passed = 0
        self.failed = 0
        self.failures: list[str] = []

    def _env(self, home: Path, kubeconfig: Path) -> dict[str, str]:
        home.mkdir(parents=True, exist_ok=True)
        tmp = self.workdir / "tmp"
        tmp.mkdir(parents=True, exist_ok=True)
        return {
            "PATH": f"{self.kubectl.parent}:{os.environ.get('PATH', '/usr/bin:/bin')}",
            "HOME": str(home),
            "LANG": "C.UTF-8",
            "TMPDIR": str(tmp),
            "KUBECONFIG": str(kubeconfig),
        }

    def run_kubectl(
        self,
        *args: str,
        stdin: str | dict | None = None,
        kubeconfig: Path | None = None,
        timeout: float = 30,
    ) -> subprocess.CompletedProcess[str]:
        kc = kubeconfig if kubeconfig is not None else self.server.kubeconfig
        cache = self.ro_cache if kubeconfig is not None else self.shared_cache
        home = self.workdir / ("ro-home" if kubeconfig is not None else "admin-home")
        cmd = [str(self.kubectl), f"--kubeconfig={kc}", f"--cache-dir={cache}", *args]
        input_text: str | None
        if stdin is None:
            input_text = None
        elif isinstance(stdin, str):
            input_text = stdin
        else:
            input_text = json.dumps(stdin)
        rc, out, err = run_in_group(cmd, input_text, timeout, self._env(home, kc), self.workdir)
        if rc is None:
            return subprocess.CompletedProcess(cmd, 124, out, err + f"\n<timed out after {timeout}s>")
        return subprocess.CompletedProcess(cmd, rc, out, err)

    def expect_not_found(
        self,
        resource: str,
        name: str,
        *,
        namespace: str | None = None,
        context: str = "",
    ) -> None:
        """Verify that `kubectl get <resource> <name>` fails specifically with
        HTTP 404 NotFound (both in stderr and in the server request observer),
        so a 403/500/transport error can never pass as absence."""
        ns = self.ns if namespace is None else namespace
        self.server.clear_requests()
        r = self.run_kubectl("get", resource, name, "-n", ns)
        prefix = f"{context}: " if context else ""
        expect(
            r.returncode != 0,
            f"{prefix}{resource}/{name} still exists (stdout={r.stdout!r})",
        )
        stderr_l = r.stderr.lower()
        expect(
            "not found" in stderr_l and name.lower() in stderr_l,
            f"{prefix}expected NotFound for {resource}/{name} in stderr, got: {r.stderr!r}",
        )
        reqs = self.server.get_requests()
        expect(
            any(
                q["method"] == "GET"
                and f"/namespaces/{ns}/" in urlsplit(q["target"]).path
                and urlsplit(q["target"]).path.endswith(f"/{name}")
                and q["status"] == 404
                for q in reqs
            ),
            f"{prefix}expected HTTP 404 GET for {resource}/{name} in ns {ns}, got: {reqs}",
        )

    def _create_namespace_with_default_sa(self, ns: str) -> None:
        r_ns = self.run_kubectl("create", "namespace", ns)
        expect(r_ns.returncode == 0, f"create namespace {ns} failed: {r_ns.stderr}")
        r_sa = self.run_kubectl("create", "serviceaccount", "default", "-n", ns)
        expect(r_sa.returncode == 0, f"create default sa in {ns} failed: {r_sa.stderr}")

    def check(self, name: str, fn) -> None:
        t0 = time.monotonic()
        try:
            detail = fn()
            dt_ms = int((time.monotonic() - t0) * 1000)
            self.passed += 1
            suffix = f" ({detail})" if detail else ""
            print(f"  [PASS] kubectl-{self.slot} ({self.version}) {name}{suffix} [{dt_ms}ms]")
        except Exception as e:  # noqa: BLE001
            dt_ms = int((time.monotonic() - t0) * 1000)
            self.failed += 1
            msg = f"kubectl-{self.slot} ({self.version}) {name}: {e}"
            self.failures.append(msg)
            print(f"  [FAIL] {msg} [{dt_ms}ms]", file=sys.stderr)

    # ---- Test cases --------------------------------------------------------

    def test_01_core_crud_all_kinds(self) -> str:
        # 1. Namespace (imperative) + default ServiceAccount (manifest).
        r = self.run_kubectl("create", "namespace", self.ns, "-o", "json")
        expect(r.returncode == 0, f"create namespace failed: {r.stderr}")
        ns_doc = json.loads(r.stdout)
        expect(ns_doc["kind"] == "Namespace" and ns_doc["metadata"]["name"] == self.ns, ns_doc)
        expect(bool(ns_doc["metadata"].get("uid")), "Namespace missing uid")
        expect(ns_doc.get("status", {}).get("phase") == "Active", ns_doc)

        sa_default = {"apiVersion": "v1", "kind": "ServiceAccount", "metadata": {"name": "default"}}
        r = self.run_kubectl("create", "-n", self.ns, "-f", "-", "-o", "json", stdin=sa_default)
        expect(r.returncode == 0, f"create default SA failed: {r.stderr}")

        # 2. ServiceAccount (imperative).
        r = self.run_kubectl("create", "serviceaccount", "sa-app", "-n", self.ns, "-o", "json")
        expect(r.returncode == 0, f"create serviceaccount failed: {r.stderr}")
        sa_doc = json.loads(r.stdout)
        expect(sa_doc["kind"] == "ServiceAccount" and sa_doc["metadata"]["name"] == "sa-app", sa_doc)

        # 3. ConfigMap (imperative + manifest).
        r = self.run_kubectl(
            "create",
            "configmap",
            "cm-imp",
            "-n",
            self.ns,
            "--from-literal=a=1",
            "--from-literal=b=two",
            "-o",
            "json",
        )
        expect(r.returncode == 0, f"create cm-imp failed: {r.stderr}")
        cm1 = json.loads(r.stdout)
        expect(cm1["data"] == {"a": "1", "b": "two"}, cm1)
        expect(bool(cm1["metadata"].get("uid")) and bool(cm1["metadata"].get("resourceVersion")), cm1)

        r = self.run_kubectl(
            "create",
            "-n",
            self.ns,
            "-f",
            "-",
            "-o",
            "name",
            stdin=_cm("cm-file", {"k": "v"}, labels={"tier": "web"}),
        )
        expect(r.returncode == 0 and r.stdout.strip() == "configmap/cm-file", f"rc={r.returncode} out={r.stdout!r} err={r.stderr!r}")

        # 4. Secret (imperative + manifest).
        r = self.run_kubectl(
            "create",
            "secret",
            "generic",
            "sec-imp",
            "-n",
            self.ns,
            "--from-literal=token=hunter2",
            "-o",
            "json",
        )
        expect(r.returncode == 0, f"create secret failed: {r.stderr}")
        sec = json.loads(r.stdout)
        expect(sec["type"] == "Opaque", sec)
        expect(base64.b64decode(sec["data"]["token"]).decode() == "hunter2", sec)

        # 5. Service (manifest + imperative clusterip).
        r = self.run_kubectl("create", "-n", self.ns, "-f", "-", "-o", "json", stdin=_service("svc-web"))
        expect(r.returncode == 0, f"create service manifest failed: {r.stderr}")
        svc = json.loads(r.stdout)
        expect(svc["spec"]["type"] == "ClusterIP" and bool(svc["spec"].get("clusterIP")), svc)

        r = self.run_kubectl(
            "create",
            "service",
            "clusterip",
            "svc-imp",
            "-n",
            self.ns,
            "--tcp=8080:80",
            "-o",
            "json",
        )
        expect(r.returncode == 0, f"create service imperative failed: {r.stderr}")
        svc_imp = json.loads(r.stdout)
        expect(svc_imp["spec"]["ports"][0]["port"] == 8080 and svc_imp["spec"]["ports"][0]["targetPort"] == 80, svc_imp)

        # 6. Pod (manifest; verifies ServiceAccount admission defaults & volume projection).
        r = self.run_kubectl("create", "-n", self.ns, "-f", "-", "-o", "json", stdin=_pod("pod-web"))
        expect(r.returncode == 0, f"create pod failed: {r.stderr}")
        pod_doc = json.loads(r.stdout)
        expect(pod_doc["spec"].get("serviceAccountName") == "default", pod_doc)
        vols = pod_doc["spec"].get("volumes") or []
        expect(any(v.get("name", "").startswith("kube-api-access-") for v in vols), f"missing SA projected volume: {vols}")

        # 7. Deployment (manifest).
        r = self.run_kubectl("create", "-n", self.ns, "-f", "-", "-o", "json", stdin=_deployment("dep-web", replicas=3))
        expect(r.returncode == 0, f"create deployment failed: {r.stderr}")
        dep_doc = json.loads(r.stdout)
        expect(dep_doc["kind"] == "Deployment" and dep_doc["spec"]["replicas"] == 3, dep_doc)

        # Verify GET on all 7 kinds and list on configmaps.
        for kind_ref in (
            f"namespace/{self.ns}",
            "configmap/cm-imp",
            "secret/sec-imp",
            "service/svc-web",
            "pod/pod-web",
            "deployment/dep-web",
            "serviceaccount/sa-app",
        ):
            rg = self.run_kubectl("get", kind_ref, "-n", self.ns, "-o", "name")
            expect(rg.returncode == 0 and bool(rg.stdout.strip()), f"get {kind_ref} failed: {rg.stderr}")

        # Verify DELETE removes an object cleanly.
        rd = self.run_kubectl("delete", "service", "svc-imp", "-n", self.ns)
        expect(rd.returncode == 0 and 'service "svc-imp" deleted' in rd.stdout, f"out={rd.stdout!r} err={rd.stderr!r}")
        self.expect_not_found("service", "svc-imp", context="after delete")
        return "Namespace, ConfigMap, Secret, Service, Pod, Deployment, ServiceAccount CRUD OK"

    def test_02_output_formats(self) -> str:
        # -o yaml
        ry = self.run_kubectl("get", "configmap", "cm-imp", "-n", self.ns, "-o", "yaml")
        expect(ry.returncode == 0, ry.stderr)
        for tok in ("apiVersion: v1", "kind: ConfigMap", "name: cm-imp", 'a: "1"', "b: two"):
            expect(tok in ry.stdout, f"missing {tok!r} in yaml:\n{ry.stdout}")

        # -o json (single + collection)
        rj = self.run_kubectl("get", "configmaps", "-n", self.ns, "-o", "json")
        expect(rj.returncode == 0, rj.stderr)
        cm_list = json.loads(rj.stdout)
        expect(cm_list["kind"] == "List" or cm_list["kind"] == "ConfigMapList", cm_list.get("kind"))
        names = {item["metadata"]["name"] for item in cm_list["items"]}
        expect({"cm-imp", "cm-file"} <= names, f"missing expected configmaps in {names}")

        # -o wide (server-side Table printing across kinds)
        for res, expect_cols, expect_row in (
            ("pods", ("NAME", "READY", "STATUS", "IP", "NODE"), "pod-web"),
            ("services", ("NAME", "TYPE", "CLUSTER-IP", "PORT(S)"), "svc-web"),
            ("deployments", ("NAME", "READY", "CONTAINERS", "IMAGES"), "dep-web"),
            ("configmaps", ("NAME", "DATA", "AGE"), "cm-imp"),
        ):
            rw = self.run_kubectl("get", res, "-n", self.ns, "-o", "wide")
            expect(rw.returncode == 0, f"get {res} -o wide failed: {rw.stderr}")
            lines = [ln for ln in rw.stdout.splitlines() if ln.strip()]
            expect(len(lines) >= 2, f"expected header+rows for {res} -o wide:\n{rw.stdout}")
            for col in expect_cols:
                expect(col in lines[0], f"{res} -o wide header missing {col!r}: {lines[0]!r}")
            expect(any(expect_row in ln for ln in lines[1:]), f"{res} -o wide missing {expect_row!r}:\n{rw.stdout}")

        # -o name (single + multi-kind)
        rn = self.run_kubectl("get", "configmap/cm-imp", "secret/sec-imp", "-n", self.ns, "-o", "name")
        expect(rn.returncode == 0, rn.stderr)
        expect(
            [ln.strip() for ln in rn.stdout.splitlines() if ln.strip()] == ["configmap/cm-imp", "secret/sec-imp"],
            f"unexpected -o name output: {rn.stdout!r}",
        )

        # -o jsonpath (simple, nested, and range over collection)
        rjp1 = self.run_kubectl("get", "configmap", "cm-imp", "-n", self.ns, "-o", "jsonpath={.data.a}")
        expect(rjp1.returncode == 0 and rjp1.stdout == "1", f"rc={rjp1.returncode} out={rjp1.stdout!r}")

        rjp2 = self.run_kubectl(
            "get",
            "deployment",
            "dep-web",
            "-n",
            self.ns,
            "-o",
            "jsonpath={.spec.template.spec.containers[0].image}",
        )
        expect(rjp2.returncode == 0 and rjp2.stdout == "nginx:1.27-alpine", f"out={rjp2.stdout!r} err={rjp2.stderr!r}")

        rjp_range = self.run_kubectl(
            "get",
            "configmaps",
            "-n",
            self.ns,
            "-o",
            r'jsonpath={range .items[*]}{.metadata.name}={.data.a}{"\n"}{end}',
        )
        expect(rjp_range.returncode == 0, rjp_range.stderr)
        range_lines = [ln.strip() for ln in rjp_range.stdout.splitlines() if ln.strip()]
        expect("cm-imp=1" in range_lines and "cm-file=" in range_lines, f"jsonpath range output: {range_lines}")

        # -o custom-columns
        rcc = self.run_kubectl(
            "get",
            "configmap",
            "cm-imp",
            "cm-file",
            "-n",
            self.ns,
            "-o",
            "custom-columns=NAME:.metadata.name,A:.data.a,TIER:.metadata.labels.tier",
        )
        expect(rcc.returncode == 0, rcc.stderr)
        cc_lines = [ln.split() for ln in rcc.stdout.splitlines() if ln.strip()]
        expect(cc_lines[0] == ["NAME", "A", "TIER"], cc_lines)
        expect(["cm-imp", "1", "<none>"] in cc_lines and ["cm-file", "<none>", "web"] in cc_lines, cc_lines)
        return "yaml, json, wide, name, jsonpath(nested+range), custom-columns OK"

    def test_03_replace_conflict_and_force(self) -> str:
        rc = self.run_kubectl("create", "-n", self.ns, "-f", "-", "-o", "json", stdin=_cm("cm-rep", {"v": "1"}))
        expect(rc.returncode == 0, rc.stderr)
        orig = json.loads(rc.stdout)
        rv1 = orig["metadata"]["resourceVersion"]
        uid1 = orig["metadata"]["uid"]

        # Valid replace with matching resourceVersion succeeds and bumps RV.
        updated_doc = _cm("cm-rep", {"v": "2"}, namespace=self.ns, resource_version=rv1)
        rr = self.run_kubectl("replace", "-n", self.ns, "-f", "-", "-o", "json", stdin=updated_doc)
        expect(rr.returncode == 0, f"replace valid RV failed: {rr.stderr}")
        after = json.loads(rr.stdout)
        rv2 = after["metadata"]["resourceVersion"]
        expect(after["data"] == {"v": "2"}, after)
        expect(after["metadata"]["uid"] == uid1, "replace must preserve UID")
        expect(int(rv2) > int(rv1), f"expected RV bump: rv1={rv1} rv2={rv2}")

        # Stale resourceVersion must fail with 409 Conflict.
        self.server.clear_requests()
        stale_doc = _cm("cm-rep", {"v": "stale"}, namespace=self.ns, resource_version=rv1)
        rs = self.run_kubectl("replace", "-n", self.ns, "-f", "-", stdin=stale_doc)
        expect(rs.returncode != 0, "stale RV replace unexpectedly succeeded")
        expect(
            "the object has been modified" in rs.stderr or "conflict" in rs.stderr.lower(),
            f"expected 409 Conflict stderr, got: {rs.stderr!r}",
        )
        reqs = self.server.get_requests()
        expect(
            any(q["method"] == "PUT" and f"/namespaces/{self.ns}/configmaps/cm-rep" in q["target"] and q["status"] == 409 for q in reqs),
            f"expected HTTP 409 on PUT in server log: {reqs}",
        )

        # replace --force deletes and recreates with a brand new UID.
        rf = self.run_kubectl(
            "replace",
            "--force",
            "-n",
            self.ns,
            "-f",
            "-",
            stdin=_cm("cm-rep", {"v": "forced"}, namespace=self.ns),
        )
        expect(rf.returncode == 0, f"replace --force failed: {rf.stderr}")
        expect("replaced" in rf.stdout, f"unexpected replace --force stdout: {rf.stdout!r}")
        rg = self.run_kubectl("get", "configmap", "cm-rep", "-n", self.ns, "-o", "json")
        expect(rg.returncode == 0, rg.stderr)
        forced_doc = json.loads(rg.stdout)
        expect(forced_doc["data"] == {"v": "forced"}, forced_doc)
        expect(forced_doc["metadata"]["uid"] != uid1, "replace --force must recreate with a new UID")
        return f"RV {rv1}->{rv2}, stale 409 Conflict, --force new UID OK"

    def test_04_error_codes_and_dry_run(self) -> str:
        # Duplicate create -> 409 AlreadyExists.
        self.server.clear_requests()
        r_dup = self.run_kubectl("create", "configmap", "cm-imp", "-n", self.ns, "--from-literal=a=1")
        expect(r_dup.returncode != 0, "duplicate create unexpectedly succeeded")
        expect("already exists" in r_dup.stderr.lower(), f"expected AlreadyExists stderr: {r_dup.stderr!r}")
        expect(any(q["method"] == "POST" and q["status"] == 409 for q in self.server.get_requests()), "missing 409 POST in server log")

        # Missing get -> 404 NotFound.
        self.server.clear_requests()
        r_nf = self.run_kubectl("get", "configmap", "no-such-cm", "-n", self.ns)
        expect(r_nf.returncode != 0, "get missing cm unexpectedly succeeded")
        expect("not found" in r_nf.stderr.lower(), f"expected NotFound stderr: {r_nf.stderr!r}")
        expect(any(q["method"] == "GET" and q["status"] == 404 for q in self.server.get_requests()), "missing 404 GET in server log")

        # Missing delete -> 404, vs --ignore-not-found -> rc=0.
        r_dnf = self.run_kubectl("delete", "configmap", "no-such-cm", "-n", self.ns)
        expect(r_dnf.returncode != 0 and "not found" in r_dnf.stderr.lower(), r_dnf.stderr)

        r_ign = self.run_kubectl("delete", "configmap", "no-such-cm", "-n", self.ns, "--ignore-not-found")
        expect(r_ign.returncode == 0 and r_ign.stdout.strip() == "", f"rc={r_ign.returncode} out={r_ign.stdout!r} err={r_ign.stderr!r}")

        # Server dry-run create validates & populates UID without persisting.
        r_dry = self.run_kubectl(
            "create",
            "configmap",
            "cm-dry",
            "-n",
            self.ns,
            "--from-literal=x=42",
            "--dry-run=server",
            "-o",
            "json",
        )
        expect(r_dry.returncode == 0, f"dry-run create failed: {r_dry.stderr}")
        dry_doc = json.loads(r_dry.stdout)
        expect(dry_doc["data"] == {"x": "42"} and bool(dry_doc["metadata"].get("uid")), dry_doc)

        self.expect_not_found("configmap", "cm-dry", context="dry-run object must not persist")

        # Server dry-run delete does not delete object.
        r_ddry = self.run_kubectl("delete", "configmap", "cm-imp", "-n", self.ns, "--dry-run=server")
        expect(r_ddry.returncode == 0 and "server dry run" in r_ddry.stdout.lower(), f"out={r_ddry.stdout!r} err={r_ddry.stderr!r}")
        r_still = self.run_kubectl("get", "configmap", "cm-imp", "-n", self.ns, "-o", "name")
        expect(r_still.returncode == 0 and r_still.stdout.strip() == "configmap/cm-imp", r_still.stderr)
        return "409 AlreadyExists, 404 NotFound, --ignore-not-found, --dry-run=server OK"

    def test_05_selectors_and_all_namespaces(self) -> str:
        self._create_namespace_with_default_sa(self.ns_b)
        tag = f"sel-{self.slug}"

        # Seed labeled ConfigMaps in self.ns and self.ns_b.
        seeds_a = [
            _cm("s-prod-fe", {"role": "fe"}, labels={"set": tag, "env": "prod", "tier": "frontend", "app": "web"}),
            _cm("s-prod-be", {"role": "be"}, labels={"set": tag, "env": "prod", "tier": "backend", "app": "api"}),
            _cm("s-dev-cache", {"role": "cache"}, labels={"set": tag, "env": "dev", "tier": "cache", "legacy": "true"}),
            _cm("s-stg-be", {"role": "worker"}, labels={"set": tag, "env": "staging", "tier": "backend", "app": "worker"}),
        ]
        r = self.run_kubectl("create", "-n", self.ns, "-f", "-", stdin={"apiVersion": "v1", "kind": "List", "items": seeds_a})
        expect(r.returncode == 0, f"seed selector configmaps in {self.ns} failed: {r.stderr}")

        r_b = self.run_kubectl(
            "create",
            "-n",
            self.ns_b,
            "-f",
            "-",
            stdin=_cm("s-other-ns", {"role": "other"}, labels={"set": tag, "env": "prod", "tier": "frontend"}),
        )
        expect(r_b.returncode == 0, f"seed configmap in {self.ns_b} failed: {r_b.stderr}")

        def get_names(ns_args: list[str], extra: list[str]) -> list[str]:
            res = self.run_kubectl("get", "configmaps", *ns_args, *extra, "-o", "json")
            expect(res.returncode == 0, f"get configmaps {extra} failed: {res.stderr}")
            doc = json.loads(res.stdout)
            return sorted(item["metadata"]["name"] for item in doc["items"])

        # Label selectors: equality, inequality, in, notin, exists, !exists, combined.
        expect(get_names(["-n", self.ns], ["-l", f"set={tag},env=prod"]) == ["s-prod-be", "s-prod-fe"], "env=prod")
        expect(get_names(["-n", self.ns], ["-l", f"set={tag},env!=dev"]) == ["s-prod-be", "s-prod-fe", "s-stg-be"], "env!=dev")
        expect(
            get_names(["-n", self.ns], ["-l", f"set={tag},tier in (frontend,backend)"])
            == ["s-prod-be", "s-prod-fe", "s-stg-be"],
            "tier in (frontend,backend)",
        )
        expect(
            get_names(["-n", self.ns], ["-l", f"set={tag},tier notin (cache)"])
            == ["s-prod-be", "s-prod-fe", "s-stg-be"],
            "tier notin (cache)",
        )
        expect(get_names(["-n", self.ns], ["-l", f"set={tag},app"]) == ["s-prod-be", "s-prod-fe", "s-stg-be"], "app exists")
        expect(get_names(["-n", self.ns], ["-l", f"set={tag},!legacy"]) == ["s-prod-be", "s-prod-fe", "s-stg-be"], "!legacy")
        expect(
            get_names(["-n", self.ns], ["-l", f"set={tag},env=prod,tier in (frontend,backend),app,!legacy"])
            == ["s-prod-be", "s-prod-fe"],
            "combined label selector",
        )

        # --all-namespaces (-A) across both namespaces.
        r_all = self.run_kubectl("get", "configmaps", "-A", "-l", f"set={tag}", "-o", "json")
        expect(r_all.returncode == 0, r_all.stderr)
        all_pairs = sorted((it["metadata"]["namespace"], it["metadata"]["name"]) for it in json.loads(r_all.stdout)["items"])
        expect(
            all_pairs
            == sorted(
                [
                    (self.ns, "s-dev-cache"),
                    (self.ns, "s-prod-be"),
                    (self.ns, "s-prod-fe"),
                    (self.ns, "s-stg-be"),
                    (self.ns_b, "s-other-ns"),
                ]
            ),
            f"-A returned wrong pairs: {all_pairs}",
        )

        # Field selectors: metadata.name, metadata.namespace (with -A).
        expect(
            get_names(["-n", self.ns], ["--field-selector=metadata.name=s-prod-fe"]) == ["s-prod-fe"],
            "field-selector metadata.name",
        )
        expect(
            get_names(["-A"], ["-l", f"set={tag}", f"--field-selector=metadata.namespace={self.ns_b}"]) == ["s-other-ns"],
            "field-selector metadata.namespace",
        )

        # Unsupported field selector -> 400 BadRequest.
        r_bad_fs = self.run_kubectl("get", "configmaps", "-n", self.ns, "--field-selector=data.role=fe")
        expect(r_bad_fs.returncode != 0, "unsupported field-selector unexpectedly succeeded")
        expect(
            "badrequest" in r_bad_fs.stderr.lower() and '"data.role" is not a known field selector' in r_bad_fs.stderr,
            r_bad_fs.stderr,
        )

        # Pod field selectors: spec.nodeName and status.phase!
        pod_a = _pod("pf-node-a", labels={"set": tag}, node_name="node-a")
        pod_b = _pod("pf-node-b", labels={"set": tag}, node_name="node-b")
        rp = self.run_kubectl("create", "-n", self.ns, "-f", "-", stdin={"apiVersion": "v1", "kind": "List", "items": [pod_a, pod_b]})
        expect(rp.returncode == 0, f"create pods for field-selector failed: {rp.stderr}")

        # Update pf-node-a status.phase -> Running via /status subresource so status.phase selector is non-trivial.
        rg_a = self.run_kubectl("get", "pod", "pf-node-a", "-n", self.ns, "-o", "json")
        expect(rg_a.returncode == 0, rg_a.stderr)
        pa_doc = json.loads(rg_a.stdout)
        pa_doc["status"] = {"phase": "Running"}
        rs_put = self.client.request(
            "PUT",
            f"/api/v1/namespaces/{self.ns}/pods/pf-node-a/status",
            body=json.dumps(pa_doc).encode("utf-8"),
        )
        expect(rs_put.data["status"] == 200 and rs_put.data["body"]["status"]["phase"] == "Running", rs_put.data)

        def get_pod_names(fs: str) -> list[str]:
            res = self.run_kubectl("get", "pods", "-n", self.ns, "-l", f"set={tag}", f"--field-selector={fs}", "-o", "json")
            expect(res.returncode == 0, f"get pods --field-selector={fs} failed: {res.stderr}")
            return sorted(it["metadata"]["name"] for it in json.loads(res.stdout)["items"])

        expect(get_pod_names("spec.nodeName=node-a") == ["pf-node-a"], "spec.nodeName=node-a")
        expect(get_pod_names("spec.nodeName!=node-a") == ["pf-node-b"], "spec.nodeName!=node-a")
        expect(get_pod_names("status.phase=Running") == ["pf-node-a"], "status.phase=Running")
        expect(get_pod_names("status.phase=Pending") == ["pf-node-b"], "status.phase=Pending")
        return "-l (eq/neq/in/notin/exists/!exists/combined), --field-selector (name/ns/nodeName/phase), -A OK"

    def test_06_chunked_list_pagination_and_410_gone(self) -> str:
        count = 27
        tag = f"page-{self.slug}"
        want_names = [f"page-{i:02d}" for i in range(count)]
        seed_list = {
            "apiVersion": "v1",
            "kind": "List",
            "items": [_cm(name, {"idx": str(i)}, labels={"page-set": tag}) for i, name in enumerate(want_names)],
        }
        r_seed = self.run_kubectl("create", "-n", self.ns, "-f", "-", stdin=seed_list)
        expect(r_seed.returncode == 0, f"seed 27 chunked configmaps failed: {r_seed.stderr}")

        # Run kubectl get --chunk-size=5 -o json and observe every HTTP request server-side.
        self.server.clear_requests()
        r_chunk = self.run_kubectl("get", "configmaps", "-n", self.ns, "-l", f"page-set={tag}", "--chunk-size=5", "-o", "json")
        expect(r_chunk.returncode == 0, f"chunked list failed: {r_chunk.stderr}")
        doc = json.loads(r_chunk.stdout)
        got_names = [it["metadata"]["name"] for it in doc["items"]]
        expect(len(got_names) == count, f"expected {count} items, got {len(got_names)}")
        expect(len(set(got_names)) == count, f"duplicate items returned in chunked list: {got_names}")
        expect(sorted(got_names) == want_names, f"item mismatch: missing={set(want_names)-set(got_names)} extra={set(got_names)-set(want_names)}")

        # Prove via server-side /requests that kubectl actually issued chunked limit=5 + continue=... calls!
        reqs = self.server.get_requests()
        list_reqs = [
            q
            for q in reqs
            if q["method"] == "GET" and urlsplit(q["target"]).path == f"/api/v1/namespaces/{self.ns}/configmaps"
        ]
        # 27 items at chunk-size=5 -> 6 pages (5,5,5,5,5,2).
        expect(len(list_reqs) >= 6, f"expected >= 6 chunked GET requests, got {len(list_reqs)}: {list_reqs}")
        first_qs = parse_qs(urlsplit(list_reqs[0]["target"]).query)
        expect(first_qs.get("limit") == ["5"] and "continue" not in first_qs, f"first chunk query: {list_reqs[0]}")
        cont_reqs = [q for q in list_reqs[1:] if "continue" in parse_qs(urlsplit(q["target"]).query)]
        expect(len(cont_reqs) >= 5, f"expected >= 5 continue requests, got {len(cont_reqs)}: {list_reqs}")
        for q in list_reqs:
            qs = parse_qs(urlsplit(q["target"]).query)
            expect(qs.get("limit") == ["5"] and q["status"] == 200, f"unexpected chunk request: {q}")

        # Invalid continue token -> 400 BadRequest.
        r_bad = self.client.request(
            "GET",
            f"/api/v1/namespaces/{self.ns}/configmaps?labelSelector={quote(f'page-set={tag}')}&limit=5&continue=not-a-valid-token",
        )
        expect(r_bad.data["status"] == 400 and r_bad.data["body"]["reason"] == "BadRequest", r_bad.data)

        # Compacted / expired continue token -> 410 Gone (Expired).
        observed_cont_url = cont_reqs[0]["target"]
        r_p1 = self.client.request(
            "GET",
            f"/api/v1/namespaces/{self.ns}/configmaps?labelSelector={quote(f'page-set={tag}')}&limit=5",
        )
        expect(r_p1.data["status"] == 200, r_p1.data)
        cont_token = r_p1.data["body"]["metadata"].get("continue", "")
        expect(bool(cont_token), f"expected continue token on page 1: {r_p1.data['body']['metadata']}")

        # Advance store revision past the pinned continue revisions, then compact to head!
        r_bump = self.run_kubectl("create", "configmap", "cm-compact-bump", "-n", self.ns, "--from-literal=z=1")
        expect(r_bump.returncode == 0, r_bump.stderr)
        self.server.compact()

        # Replay the observed continuation URL through this slot's real `kubectl get --raw`.
        self.server.clear_requests()
        r_raw_exp = self.run_kubectl("get", "--raw", observed_cont_url)
        expect(
            r_raw_exp.returncode != 0,
            f"kubectl get --raw accepted expired continue token: out={r_raw_exp.stdout!r}",
        )
        raw_err_l = r_raw_exp.stderr.lower()
        expect(
            "expired" in raw_err_l and ("continue" in raw_err_l or "too old" in raw_err_l),
            f"expected 410 Expired diagnostic in kubectl get --raw stderr, got: {r_raw_exp.stderr!r}",
        )
        want_u = urlsplit(observed_cont_url)
        want_qs = parse_qs(want_u.query)
        raw_reqs = self.server.get_requests()
        expect(
            any(
                q["method"] == "GET"
                and urlsplit(q["target"]).path == want_u.path
                and parse_qs(urlsplit(q["target"]).query) == want_qs
                and q["status"] == 410
                for q in raw_reqs
            ),
            f"expected matching GET {observed_cont_url!r} with HTTP 410 in /requests, got: {raw_reqs}",
        )

        # Also assert raw HTTP Status.reason == "Expired" directly.
        r_exp = self.client.request(
            "GET",
            f"/api/v1/namespaces/{self.ns}/configmaps?labelSelector={quote(f'page-set={tag}')}&limit=5&continue={quote(cont_token)}",
        )
        expect(
            r_exp.data["status"] == 410 and r_exp.data["body"]["reason"] == "Expired",
            f"expected 410 Expired for compacted continue token, got: {r_exp.data}",
        )
        return (
            f"27 items across {len(list_reqs)} limit=5 requests ({len(cont_reqs)} continue), "
            f"400 invalid + 410 Expired (kubectl --raw + HTTP) OK"
        )

    def test_07_delete_cascade_grace_period_and_finalizers(self) -> str:
        # 1. --cascade=background: immediate deletion (no GC finalizer).
        r = self.run_kubectl("create", "configmap", "cas-bg", "-n", self.ns, "--from-literal=a=1")
        expect(r.returncode == 0, r.stderr)
        rd = self.run_kubectl("delete", "configmap", "cas-bg", "-n", self.ns, "--cascade=background")
        expect(rd.returncode == 0, rd.stderr)
        self.expect_not_found("configmap", "cas-bg", context="after --cascade=background")

        # 2. --cascade=foreground: adds `foregroundDeletion` finalizer + sets deletionTimestamp.
        r = self.run_kubectl("create", "configmap", "cas-fg", "-n", self.ns, "--from-literal=a=1")
        expect(r.returncode == 0, r.stderr)
        rd = self.run_kubectl("delete", "configmap", "cas-fg", "-n", self.ns, "--cascade=foreground", "--wait=false")
        expect(rd.returncode == 0, rd.stderr)
        rg = self.run_kubectl("get", "configmap", "cas-fg", "-n", self.ns, "-o", "json")
        expect(rg.returncode == 0, f"cas-fg vanished before foregroundDeletion finalizer cleared: {rg.stderr}")
        fg_doc = json.loads(rg.stdout)
        expect(bool(fg_doc["metadata"].get("deletionTimestamp")), f"missing deletionTimestamp: {fg_doc['metadata']}")
        expect("foregroundDeletion" in fg_doc["metadata"].get("finalizers", []), f"missing foregroundDeletion finalizer: {fg_doc['metadata']}")
        # Clear finalizer -> object disappears.
        rp = self.run_kubectl("patch", "configmap", "cas-fg", "-n", self.ns, "--type=json", "-p", '[{"op":"remove","path":"/metadata/finalizers"}]')
        expect(rp.returncode == 0, rp.stderr)
        self.expect_not_found("configmap", "cas-fg", context="after clearing foregroundDeletion finalizer")

        # 3. --cascade=orphan: adds `orphan` finalizer + sets deletionTimestamp.
        r = self.run_kubectl("create", "configmap", "cas-orph", "-n", self.ns, "--from-literal=a=1")
        expect(r.returncode == 0, r.stderr)
        rd = self.run_kubectl("delete", "configmap", "cas-orph", "-n", self.ns, "--cascade=orphan", "--wait=false")
        expect(rd.returncode == 0, rd.stderr)
        rg = self.run_kubectl("get", "configmap", "cas-orph", "-n", self.ns, "-o", "json")
        expect(rg.returncode == 0, f"cas-orph vanished before orphan finalizer cleared: {rg.stderr}")
        orph_doc = json.loads(rg.stdout)
        expect(bool(orph_doc["metadata"].get("deletionTimestamp")), f"missing deletionTimestamp: {orph_doc['metadata']}")
        expect("orphan" in orph_doc["metadata"].get("finalizers", []), f"missing orphan finalizer: {orph_doc['metadata']}")
        rp = self.run_kubectl("patch", "configmap", "cas-orph", "-n", self.ns, "--type=json", "-p", '[{"op":"remove","path":"/metadata/finalizers"}]')
        expect(rp.returncode == 0, rp.stderr)
        self.expect_not_found("configmap", "cas-orph", context="after clearing orphan finalizer")

        # 4. --grace-period=0 on a scheduled Pod (immediate removal with --force).
        r = self.run_kubectl("create", "-n", self.ns, "-f", "-", stdin=_pod("gp-zero", node_name="node-a"))
        expect(r.returncode == 0, r.stderr)
        rd0 = self.run_kubectl("delete", "pod", "gp-zero", "-n", self.ns, "--grace-period=0", "--force")
        expect(rd0.returncode == 0, f"delete --grace-period=0 --force failed: {rd0.stderr}")
        self.expect_not_found("pod", "gp-zero", context="after --grace-period=0 --force")

        # 5. --grace-period=30 on a scheduled Pod with a custom finalizer: verifies deletionGracePeriodSeconds=30 + shortening!
        r = self.run_kubectl(
            "create",
            "-n",
            self.ns,
            "-f",
            "-",
            stdin=_pod("gp-30", node_name="node-a", finalizers=[HOLD_FINALIZER]),
        )
        expect(r.returncode == 0, r.stderr)
        rd30 = self.run_kubectl("delete", "pod", "gp-30", "-n", self.ns, "--grace-period=30", "--wait=false")
        expect(rd30.returncode == 0, rd30.stderr)
        rg30 = self.run_kubectl("get", "pod", "gp-30", "-n", self.ns, "-o", "json")
        expect(rg30.returncode == 0, rg30.stderr)
        gp_doc = json.loads(rg30.stdout)
        expect(bool(gp_doc["metadata"].get("deletionTimestamp")), gp_doc["metadata"])
        expect(gp_doc["metadata"].get("deletionGracePeriodSeconds") == 30, f"expected deletionGracePeriodSeconds=30: {gp_doc['metadata']}")
        expect(gp_doc["metadata"].get("finalizers") == [HOLD_FINALIZER], gp_doc["metadata"])

        # Shortening grace period from 30 -> 5 succeeds.
        rd5 = self.run_kubectl("delete", "pod", "gp-30", "-n", self.ns, "--grace-period=5", "--wait=false")
        expect(rd5.returncode == 0, rd5.stderr)
        rg5 = self.run_kubectl("get", "pod", "gp-30", "-n", self.ns, "-o", "json")
        expect(rg5.returncode == 0, rg5.stderr)
        expect(json.loads(rg5.stdout)["metadata"].get("deletionGracePeriodSeconds") == 5, rg5.stdout)

        # Remove finalizer and force-delete gp-30 cleanly.
        rp = self.run_kubectl("patch", "pod", "gp-30", "-n", self.ns, "--type=json", "-p", '[{"op":"remove","path":"/metadata/finalizers"}]')
        expect(rp.returncode == 0, rp.stderr)
        rd_fin = self.run_kubectl("delete", "pod", "gp-30", "-n", self.ns, "--grace-period=0", "--force")
        expect(rd_fin.returncode == 0, rd_fin.stderr)
        self.expect_not_found("pod", "gp-30", context="after removing finalizer and force-delete")
        return "cascade background/foreground/orphan + grace-period 0/30/5 + finalizers OK"

    def test_08_strict_field_validation(self) -> str:
        # 1. Unknown top-level field rejected under default validation (strict) and explicit --validate=strict.
        bad_top = {**_cm("val-top", {"k": "v"}), "unknownTopField": True}
        self.server.clear_requests()
        r1 = self.run_kubectl("create", "-n", self.ns, "-f", "-", stdin=bad_top)
        expect(r1.returncode != 0, "default strict validation accepted unknownTopField")
        expect('unknown field "unknownTopField"' in r1.stderr, f"unexpected stderr: {r1.stderr!r}")
        expect(any(q["method"] == "POST" and q["status"] == 400 for q in self.server.get_requests()), "expected 400 POST")

        # 2. Unknown nested field on Pod (`spec.nonExistentField: 123`) rejected with --validate=strict.
        bad_pod = _pod("val-pod")
        bad_pod["spec"]["nonExistentField"] = 123
        self.server.clear_requests()
        r2 = self.run_kubectl("create", "-n", self.ns, "-f", "-", "--validate=strict", stdin=bad_pod)
        expect(r2.returncode != 0, "--validate=strict accepted spec.nonExistentField")
        expect('unknown field "spec.nonExistentField"' in r2.stderr, f"unexpected stderr: {r2.stderr!r}")
        expect(any(q["method"] == "POST" and q["status"] == 400 for q in self.server.get_requests()), "expected 400 POST")

        # 3. Duplicate key rejected under server-side fieldValidation=Strict (via `kubectl create --raw`
        #    so kubectl does not deduplicate JSON keys in its client-side unstructured map, plus direct HTTPS).
        dup_json = (
            '{"apiVersion":"v1","kind":"ConfigMap",'
            '"metadata":{"name":"val-dup","name":"val-dup"},'
            '"data":{"a":"1","a":"2"}}'
        )
        self.server.clear_requests()
        r3 = self.run_kubectl(
            "create",
            "--raw",
            f"/api/v1/namespaces/{self.ns}/configmaps?fieldValidation=Strict",
            "-f",
            "-",
            stdin=dup_json,
        )
        expect(r3.returncode != 0, "fieldValidation=Strict accepted duplicate key JSON via kubectl --raw")
        expect("duplicate field" in r3.stderr.lower(), f"expected duplicate field error in stderr: {r3.stderr!r}")
        expect(any(q["method"] == "POST" and q["status"] == 400 for q in self.server.get_requests()), "expected 400 POST for dup keys")

        r3_http = self.client.request(
            "POST",
            f"/api/v1/namespaces/{self.ns}/configmaps?fieldValidation=Strict",
            body=dup_json.encode("utf-8"),
        )
        expect(r3_http.data["status"] == 400, f"expected 400 on duplicate key POST, got: {r3_http.data}")
        expect("duplicate field" in r3_http.data["body"]["message"], r3_http.data)

        # 4. Wrong field type rejected (`spec.replicas: "not-an-int"`).
        bad_type = _deployment("val-type")
        bad_type["spec"]["replicas"] = "not-an-int"
        self.server.clear_requests()
        r4 = self.run_kubectl("create", "-n", self.ns, "-f", "-", "--validate=strict", stdin=bad_type)
        expect(r4.returncode != 0, "--validate=strict accepted wrong type for spec.replicas")
        r4_err_l = r4.stderr.lower()
        expect(
            "badrequest" in r4_err_l
            and "spec.replicas" in r4_err_l
            and ("cannot unmarshal" in r4_err_l or "int32" in r4_err_l),
            f"expected type error diagnostic for spec.replicas in stderr, got: {r4.stderr!r}",
        )
        reqs4 = self.server.get_requests()
        expect(
            any(
                q["method"] == "POST"
                and urlsplit(q["target"]).path == f"/apis/apps/v1/namespaces/{self.ns}/deployments"
                and q["status"] == 400
                for q in reqs4
            ),
            f"expected HTTP 400 on Deployment POST in /requests, got: {reqs4}",
        )

        # 5. --validate=warn succeeds AND emits Warning (verified on kubectl stderr AND raw HTTP Warning: 299 header).
        warn_pod = _pod("val-warn-pod")
        warn_pod["spec"]["nonExistentField"] = 123
        r5 = self.run_kubectl("create", "-n", self.ns, "-f", "-", "--validate=warn", stdin=warn_pod)
        expect(r5.returncode == 0, f"--validate=warn failed: {r5.stderr}")
        expect("pod/val-warn-pod created" in r5.stdout, r5.stdout)
        expect('unknown field "spec.nonExistentField"' in r5.stderr, f"expected warning in stderr: {r5.stderr!r}")

        warn_cm = {**_cm("val-warn-http", {"k": "v"}), "unknownTopField": True}
        r5_http = self.client.request(
            "POST",
            f"/api/v1/namespaces/{self.ns}/configmaps?fieldValidation=Warn",
            body=json.dumps(warn_cm).encode("utf-8"),
        )
        expect(r5_http.data["status"] == 201, r5_http.data)
        warn_hdr = r5_http.headers.get("warning", "")
        expect(
            warn_hdr.startswith('299 - "') and r'unknown field \"unknownTopField\"' in warn_hdr,
            f"unexpected Warning header: {warn_hdr!r}",
        )

        # 6. --validate=ignore succeeds without emitting an unknown-field warning.
        ign_cm = {**_cm("val-ign", {"k": "v"}), "unknownTopField": True}
        r6 = self.run_kubectl("create", "-n", self.ns, "-f", "-", "--validate=ignore", stdin=ign_cm)
        expect(r6.returncode == 0 and "configmap/val-ign created" in r6.stdout, f"out={r6.stdout!r} err={r6.stderr!r}")
        expect("unknownTopField" not in r6.stderr, f"unexpected warning under --validate=ignore: {r6.stderr!r}")
        return "strict rejects unknown/dup/wrong-type (400), warn emits Warning: 299, ignore silent OK"

    def test_09_rbac_and_builtin_admission(self) -> str:
        ro_kc = self.server.readonly_kubeconfig

        # --- Part A: RBAC enforcement via real non-admin mTLS kubeconfig ---
        # 1. Before any RoleBinding, rustkube-reader gets 403 Forbidden on get/list.
        self.server.clear_requests()
        r_pre = self.run_kubectl("get", "configmaps", "-n", self.ns, kubeconfig=ro_kc)
        expect(r_pre.returncode != 0, "unprivileged reader unexpectedly allowed before RoleBinding")
        expect("forbidden" in r_pre.stderr.lower(), f"expected 403 Forbidden stderr: {r_pre.stderr!r}")
        expect(any(q["status"] == 403 for q in self.server.get_requests()), "expected HTTP 403 in server log")

        # 2. Admin creates read-only Role + RoleBinding for rustkube-reader in self.ns and syncs RBAC snapshot.
        role_doc = {
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "Role",
            "metadata": {"name": "crud-reader", "namespace": self.ns},
            "rules": [{"apiGroups": [""], "resources": ["configmaps"], "verbs": ["get", "list"]}],
        }
        rb_doc = {
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "RoleBinding",
            "metadata": {"name": "crud-reader-binding", "namespace": self.ns},
            "subjects": [{"kind": "User", "apiGroup": "rbac.authorization.k8s.io", "name": "rustkube-reader"}],
            "roleRef": {"kind": "Role", "apiGroup": "rbac.authorization.k8s.io", "name": "crud-reader"},
        }
        r_rbac = self.run_kubectl("create", "-n", self.ns, "-f", "-", stdin={"apiVersion": "v1", "kind": "List", "items": [role_doc, rb_doc]})
        expect(r_rbac.returncode == 0, f"create Role+RoleBinding failed: {r_rbac.stderr}")
        self.server.sync_rbac()

        # 3. Now rustkube-reader succeeds on get & list of configmaps in self.ns.
        r_list = self.run_kubectl("get", "configmaps", "-n", self.ns, "-o", "name", kubeconfig=ro_kc)
        expect(r_list.returncode == 0 and "configmap/cm-imp" in r_list.stdout, f"ro list failed: out={r_list.stdout!r} err={r_list.stderr!r}")

        r_get = self.run_kubectl("get", "configmap", "cm-imp", "-n", self.ns, "-o", "jsonpath={.data.a}", kubeconfig=ro_kc)
        expect(r_get.returncode == 0 and r_get.stdout == "1", f"ro get failed: out={r_get.stdout!r} err={r_get.stderr!r}")

        # 4. rustkube-reader gets 403 Forbidden on create & delete!
        self.server.clear_requests()
        r_cr = self.run_kubectl("create", "configmap", "ro-denied", "-n", self.ns, "--from-literal=x=1", kubeconfig=ro_kc)
        expect(r_cr.returncode != 0 and "forbidden" in r_cr.stderr.lower(), f"ro create should be 403: {r_cr.stderr!r}")
        expect(any(q["method"] == "POST" and q["status"] == 403 for q in self.server.get_requests()), "missing 403 POST")

        self.server.clear_requests()
        r_del = self.run_kubectl("delete", "configmap", "cm-imp", "-n", self.ns, kubeconfig=ro_kc)
        expect(r_del.returncode != 0 and "forbidden" in r_del.stderr.lower(), f"ro delete should be 403: {r_del.stderr!r}")
        expect(any(q["method"] == "DELETE" and q["status"] == 403 for q in self.server.get_requests()), "missing 403 DELETE")

        # --- Part B: Built-in Admission enforcement via real kubectl ---
        # 1. NamespaceLifecycle: create in non-existent namespace -> 404 NotFound.
        ghost_ns = f"no-such-ns-{self.slug}"
        self.server.clear_requests()
        r_ghost = self.run_kubectl("create", "configmap", "ghost", "-n", ghost_ns, "--from-literal=a=1")
        expect(r_ghost.returncode != 0 and "not found" in r_ghost.stderr.lower() and ghost_ns in r_ghost.stderr, r_ghost.stderr)
        expect(any(q["method"] == "POST" and q["status"] == 404 for q in self.server.get_requests()), "missing 404 POST for missing ns")

        # 2. NamespaceLifecycle: create in Terminating namespace -> 403 Forbidden.
        term_ns = f"term-ns-{self.slug}"
        r_tns = self.run_kubectl("create", "namespace", term_ns)
        expect(r_tns.returncode == 0, r_tns.stderr)
        r_tdel = self.run_kubectl("delete", "namespace", term_ns, "--wait=false")
        expect(r_tdel.returncode == 0, r_tdel.stderr)
        r_tget = self.run_kubectl("get", "namespace", term_ns, "-o", "json")
        expect(r_tget.returncode == 0 and json.loads(r_tget.stdout)["status"]["phase"] == "Terminating", r_tget.stdout)

        self.server.clear_requests()
        r_tcr = self.run_kubectl("create", "configmap", "blocked", "-n", term_ns, "--from-literal=a=1")
        expect(r_tcr.returncode != 0, "create in Terminating namespace unexpectedly succeeded")
        expect("forbidden" in r_tcr.stderr.lower() or "terminat" in r_tcr.stderr.lower(), r_tcr.stderr)
        expect(any(q["method"] == "POST" and q["status"] == 403 for q in self.server.get_requests()), "missing 403 POST for terminating ns")

        # 3. NamespaceLifecycle: deleting immortal `default` namespace -> 403 Forbidden.
        r_imm = self.run_kubectl("delete", "namespace", "default")
        expect(r_imm.returncode != 0 and "may not be deleted" in r_imm.stderr.lower(), r_imm.stderr)

        # 4. ServiceAccount admission: Pod creation fails in namespace without `default` SA, succeeds once created.
        nosa_ns = f"no-sa-ns-{self.slug}"
        expect(self.run_kubectl("create", "namespace", nosa_ns).returncode == 0, "create no-sa namespace")
        r_nosa = self.run_kubectl("create", "-n", nosa_ns, "-f", "-", stdin=_pod("pod-nosa"))
        expect(r_nosa.returncode != 0 and "service account" in r_nosa.stderr.lower(), f"expected SA admission error: {r_nosa.stderr!r}")
        expect(self.run_kubectl("create", "serviceaccount", "default", "-n", nosa_ns).returncode == 0, "create default SA")
        r_sa_ok = self.run_kubectl("create", "-n", nosa_ns, "-f", "-", stdin=_pod("pod-nosa"))
        expect(r_sa_ok.returncode == 0, f"pod create after default SA failed: {r_sa_ok.stderr}")
        return "RBAC 403/200 + NamespaceLifecycle (404/403/immortal) + ServiceAccount admission OK"

    def run_all(self) -> bool:
        tests = [
            ("core-crud-all-kinds", self.test_01_core_crud_all_kinds),
            ("output-formats", self.test_02_output_formats),
            ("replace-conflict-and-force", self.test_03_replace_conflict_and_force),
            ("error-codes-and-dry-run", self.test_04_error_codes_and_dry_run),
            ("selectors-and-all-namespaces", self.test_05_selectors_and_all_namespaces),
            ("chunked-list-pagination-and-410-gone", self.test_06_chunked_list_pagination_and_410_gone),
            ("delete-cascade-grace-period-finalizers", self.test_07_delete_cascade_grace_period_and_finalizers),
            ("strict-field-validation", self.test_08_strict_field_validation),
            ("rbac-and-builtin-admission", self.test_09_rbac_and_builtin_admission),
        ]
        for name, fn in tests:
            self.check(name, fn)
        return self.failed == 0


def run_registered_crud_group(
    server: HarnessServer,
    slots: list[str],
    bins: dict[str, tuple[str, Path]],
    versions: dict,
    workdir: Path,
    guard: SignalGuard,
    *,
    verbose: bool = False,
) -> tuple[int, int, list[str]]:
    """Execute the repository's registered `crud` capability group from
    `tools/kubectl-skew-harness` (`--profile apiserver`) against the live
    `HarnessServer` for every selected kubectl slot."""
    group = GROUPS["crud"]
    skew_work = workdir / "skew-crud-work"
    skew_out = workdir / "skew-crud-out"
    skew_work.mkdir(parents=True, exist_ok=True)
    skew_out.mkdir(parents=True, exist_ok=True)

    aux_kubectl = bins[slots[0]][1]
    skew_bins = {f"kubectl@{s}": bins[s][1] for s in slots}
    skew_client = KubeClient(
        aux_kubectl,
        server.kubeconfig,
        skew_work,
        env=base_env(skew_work / "client-home"),
    )
    facts = _server_facts(aux_kubectl, server.kubeconfig, base_env(skew_work / "facts-home"))
    owner = RunOwner(skew_client)
    skew_args = argparse.Namespace(
        profile="apiserver",
        helm_kubectl=slots[0],
        namespace="skew",
        workdir=skew_work,
        images={k: v for k, v in versions["images"].items() if k != "comment"},
        verbose=verbose,
        keep_namespaces=False,
        reclaim_stale_namespaces=False,
        fail_fast=False,
        keep_workdir=False,
    )
    plan = [(group, slot) for slot in slots]
    print(f"==> [test-kubectl-crud] running registered skew-harness group '{group.name}' (--profile apiserver)", flush=True)
    results, interrupted = execute_plan(
        plan,
        skew_args,
        skew_bins,
        server.kubeconfig,
        skew_client,
        facts,
        versions,
        skew_out,
        owner,
        guard,
    )
    if interrupted is not None:
        raise interrupted

    summary = {
        "profile": "apiserver",
        "server": {"version": facts.get("serverVersion")},
        "results": results,
        "overall": overall_status(results),
        **({"cleanup_errors": owner.errors} if owner.errors else {}),
    }
    print(render_table(summary), flush=True)

    passed = 0
    failed = 0
    failures: list[str] = []
    if len(results) != len(slots):
        failed += 1
        failures.append(f"skew-crud: expected {len(slots)} slot results, got {len(results)}")

    for row in results:
        client_id = row["client"]
        ver = row["version"]
        passed += int(row["pass"])
        transcript_path = skew_out / group.name / f"{client_id}.json"
        step_failures = 0
        if transcript_path.is_file():
            transcript = json.loads(transcript_path.read_text())
            if transcript.get("error"):
                step_failures += 1
                failures.append(f"{client_id} ({ver}) skew-crud prepare: {transcript['error']}")
            for step in transcript.get("steps", []):
                if step.get("status") == "fail":
                    step_failures += 1
                    bad_checks = [
                        f"{c['check']} ({c.get('detail', '')})".strip()
                        for c in step.get("checks", [])
                        if not c.get("ok")
                    ]
                    err_snip = str(step.get("stderr") or "").strip().replace("\n", " | ")[:240]
                    detail = "; ".join(bad_checks) if bad_checks else "step failed"
                    if err_snip:
                        detail = f"{detail} [stderr: {err_snip}]"
                    failures.append(f"{client_id} ({ver}) skew-crud/{step['id']}: {detail}")
        if row.get("cleanup_errors"):
            for ce in row["cleanup_errors"]:
                step_failures += 1
                failures.append(f"{client_id} ({ver}) skew-crud cleanup: {ce}")
        if row["status"] != "PASS" or int(row["pass"]) == 0:
            if step_failures == 0:
                step_failures = max(1, int(row["fail"]))
                failures.append(f"{client_id} ({ver}) skew-crud status={row['status']} (pass={row['pass']}, fail={row['fail']})")
        failed += step_failures

    if summary["overall"] != "PASS" and failed == 0:
        failed += 1
        failures.append(f"skew-crud overall status={summary['overall']}")

    return passed, failed, failures


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="RustKube Phase-1 test-kubectl-crud gate")
    ap.add_argument("--harness-bin", required=True, help="Path to built rk-apiserver client_go_harness binary")
    ap.add_argument("--kubectl", help="Comma-separated kubectl minor slots (default: all pinned in versions.json)")
    ap.add_argument("--cache-dir", default=str(skew_install.default_cache_dir()), help="Pinned binary cache directory")
    ap.add_argument("-v", "--verbose", action="store_true", help="Verbose output for registered skew-harness steps")
    args = ap.parse_args(argv)

    versions = skew_install.load_versions()
    slots = args.kubectl.split(",") if args.kubectl else list(versions["kubectl"])
    bad = [s for s in slots if s not in versions["kubectl"]]
    if bad:
        raise SystemExit(f"unknown kubectl slot(s) {bad}; pinned: {', '.join(versions['kubectl'])}")

    cache = Path(args.cache_dir)
    bins = {s: (versions["kubectl"][s]["version"], skew_install.resolve(cache, "kubectl", s)) for s in slots}

    total_pass = 0
    total_fail = 0
    all_failures: list[str] = []
    t0 = time.monotonic()

    with SignalGuard() as guard:
        try:
            with tempfile.TemporaryDirectory(prefix="rk-kubectl-crud-") as td:
                workdir = Path(td)
                with HarnessServer(Path(args.harness_bin), workdir, guard=guard) as server:
                    print(f"==> [test-kubectl-crud] live rk-apiserver (RBAC + admission) ready at {server.url}", flush=True)
                    for slot in slots:
                        ver, kbin = bins[slot]
                        print(f"==> [test-kubectl-crud] testing kubectl {slot} ({ver})", flush=True)
                        runner = Runner(server, slot, ver, kbin, workdir)
                        runner.run_all()
                        total_pass += runner.passed
                        total_fail += runner.failed
                        all_failures.extend(runner.failures)

                    skew_pass, skew_fail, skew_failures = run_registered_crud_group(
                        server,
                        slots,
                        bins,
                        versions,
                        workdir,
                        guard,
                        verbose=args.verbose,
                    )
                    total_pass += skew_pass
                    total_fail += skew_fail
                    all_failures.extend(skew_failures)
        except Interrupted as exc:
            with guard.deferred():
                kill_children()
            print(
                f"test-kubectl-crud: interrupted by {signal.Signals(exc.signum).name}; harness process group cleaned up",
                file=sys.stderr,
                flush=True,
            )
            return exc.exit_code

    elapsed = round(time.monotonic() - t0, 2)
    tested = ", ".join(f"{s}={bins[s][0]}" for s in slots)
    print(f"==> [test-kubectl-crud] summary: {total_pass} passed, {total_fail} failed ({elapsed}s) [{tested}]")
    if all_failures:
        print("FAILURES:", file=sys.stderr)
        for f in all_failures:
            print("  -", f, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
