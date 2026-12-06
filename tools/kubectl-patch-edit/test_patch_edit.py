#!/usr/bin/env python3
"""Phase-1 test-gate `test-kubectl-patch-edit`: live unmodified `kubectl`
(v1.36 / v1.37 / v1.38 skew matrix) patch (json / merge / strategic), edit
round-trip with invalid & concurrent-conflict retry, `--subresource=status` /
`--subresource=scale`, `label`, `annotate`, and `set` verification against
`rk-apiserver`.

Executes BOTH:
  1. Targeted exit-criteria E2E tests across every selected pinned `kubectl`
     slot (`1.36`, `1.37`, `1.38`), asserting server-side HTTP methods, paths,
     exact `Content-Type` headers, and status codes via `/requests`.
  2. The repository's registered `GROUPS["patch-edit"]` capability group
     (`--profile apiserver`) for all Phase-1 built-in resources (deferring only
     the 12 `apiextensions.k8s.io/v1` CRD steps gated on Phase-2 `rk-crd`,
     while exercising `--subresource=status` and `--subresource=scale` on
     built-in `Deployment` and `Pod` resources).
"""

from __future__ import annotations

import argparse
import dataclasses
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
from urllib.parse import urlsplit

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

CT_JSON_PATCH = "application/json-patch+json"
CT_MERGE_PATCH = "application/merge-patch+json"
CT_STRATEGIC_PATCH = "application/strategic-merge-patch+json"

# Phase-2 `rk-crd` (`apiextensions.k8s.io/v1`) steps inside `GROUPS["patch-edit"]`.
# Every other step in `GROUPS["patch-edit"]` targets Phase-1 built-in resources
# (`ConfigMap`, `Deployment`) and runs verbatim through `execute_plan`.
PHASE2_CRD_STEP_IDS: frozenset[str] = frozenset(
    {
        "crd-create",
        "crd-established",
        "crd-served",
        "mk-widget",
        "patch-strategic-crd-unsupported",
        "patch-crd-merge",
        "patch-status",
        "patch-status-ignores-spec",
        "patch-main-ignores-status",
        "patch-scale",
        "get-status-subresource",
        "edit-subresource-status",
    }
)

# Deterministic non-interactive KUBE_EDITOR script used by `kubectl edit` tests.
# Modes:
#   set KEY VAL
#       Sets data[KEY] = VAL cleanly.
#   noop
#       Leaves the buffer unchanged (kubectl cancels edit).
#   invalid-then KEY VAL
#       1st invocation writes an invalid ConfigMap key (`Bad Key!`) so server
#       returns 422 and kubectl re-opens the editor; 2nd invocation fixes it.
#   concurrent-conflict KUBECTL KUBECONFIG CACHE NS NAME CONC_KEY CONC_VAL KEY VAL
#       1st invocation concurrently mutates the live object on the server via
#       `kubectl patch` behind `kubectl edit`'s back AND modifies the edited
#       buffer (preserving the stale pre-edit resourceVersion in the patch
#       so the server returns HTTP 409 Conflict).
EDITOR_SCRIPT = r'''
import json, os, subprocess, sys

mode = sys.argv[1]
path = sys.argv[-1]
args = sys.argv[2:-1]

count_file = os.path.join(os.path.dirname(os.path.abspath(__file__)), f"edit-count-{mode}")
n = int(open(count_file).read()) if os.path.exists(count_file) else 0
open(count_file, "w").write(str(n + 1))

if mode == "noop":
    sys.exit(0)

text = open(path).read()
body = "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))
obj = json.loads(body)

if mode == "set":
    obj.setdefault("data", {})[args[0]] = args[1]
elif mode == "invalid-then":
    if n == 0:
        obj["data"] = {"Bad Key!": "x"}
    else:
        obj.setdefault("data", {})
        obj["data"].pop("Bad Key!", None)
        obj["data"][args[0]] = args[1]
elif mode == "concurrent-conflict":
    kubectl_bin, kc, cache_dir, ns, name, conc_k, conc_v, edit_k, edit_v = args
    if n == 0:
        # Mutate the object concurrently on the server while kubectl edit holds
        # the older snapshot in its buffer.
        patch_payload = json.dumps({"data": {conc_k: conc_v}})
        proc = subprocess.run(
            [
                kubectl_bin,
                f"--kubeconfig={kc}",
                f"--cache-dir={cache_dir}",
                "patch",
                "configmap",
                name,
                "-n",
                ns,
                "--type=merge",
                "-p",
                patch_payload,
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            sys.stderr.write(f"concurrent patch failed: {proc.stderr}\n")
            sys.exit(2)
        # Pin a stale resourceVersion (pre-concurrent RV decremented or "1" if
        # kubectl strips unchanged fields from its two-way patch) so the PATCH
        # carries metadata.resourceVersion and the server enforces 409 Conflict.
        orig_rv = obj.get("metadata", {}).get("resourceVersion", "1")
        try:
            stale_rv = str(max(1, int(orig_rv) - 1))
        except ValueError:
            stale_rv = "1"
        if stale_rv == orig_rv:
            stale_rv = "0"
        obj.setdefault("metadata", {})["resourceVersion"] = stale_rv
        obj.setdefault("data", {})[edit_k] = edit_v
    else:
        obj.setdefault("data", {})[edit_k] = edit_v
else:
    sys.stderr.write(f"unknown editor mode: {mode}\n")
    sys.exit(2)

open(path, "w").write(json.dumps(obj, indent=2))
'''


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
            if not isinstance(info, dict) or not info.get("url") or not info.get("admin_url"):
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


def _cm(
    name: str,
    data: dict[str, str] | None = None,
    *,
    labels: dict[str, str] | None = None,
    annotations: dict[str, str] | None = None,
) -> dict:
    meta: dict = {"name": name}
    if labels is not None:
        meta["labels"] = labels
    if annotations is not None:
        meta["annotations"] = annotations
    doc: dict = {"apiVersion": "v1", "kind": "ConfigMap", "metadata": meta}
    if data is not None:
        doc["data"] = data
    return doc


def _pod(
    name: str,
    *,
    containers: list[dict] | None = None,
    labels: dict[str, str] | None = None,
) -> dict:
    meta: dict = {"name": name}
    if labels is not None:
        meta["labels"] = labels
    cs = containers or [{"name": "app", "image": "registry.k8s.io/pause:3.10.1"}]
    return {"apiVersion": "v1", "kind": "Pod", "metadata": meta, "spec": {"containers": cs}}


def _deployment(
    name: str,
    *,
    replicas: int = 2,
    containers: list[dict] | None = None,
) -> dict:
    cs = containers or [{"name": "app", "image": "registry.k8s.io/pause:3.10.1"}]
    return {
        "apiVersion": "apps/v1",
        "kind": "Deployment",
        "metadata": {"name": name, "labels": {"app": name}},
        "spec": {
            "replicas": replicas,
            "selector": {"matchLabels": {"app": name}},
            "template": {
                "metadata": {"labels": {"app": name}},
                "spec": {"containers": cs},
            },
        },
    }


class Runner:
    """Executes targeted patch/edit/label/annotate/set exit-criteria tests for
    one pinned kubectl slot."""

    def __init__(self, server: HarnessServer, slot: str, version: str, kubectl: Path, workdir: Path) -> None:
        self.server = server
        self.slot = slot
        self.version = version
        self.kubectl = kubectl
        self.slug = slot.replace(".", "-")
        self.ns = f"pe-{self.slug}"
        self.workdir = workdir / f"kubectl-{slot}"
        self.workdir.mkdir(parents=True, exist_ok=True)
        self.shared_cache = self.workdir / "disco-cache"
        self.shared_cache.mkdir(parents=True, exist_ok=True)
        self.editor_path = self.workdir / "edit_helper.py"
        self.editor_path.write_text(EDITOR_SCRIPT)
        self.passed = 0
        self.failed = 0
        self.failures: list[str] = []

    def _env(self, extra_env: dict[str, str] | None = None) -> dict[str, str]:
        home = self.workdir / "admin-home"
        home.mkdir(parents=True, exist_ok=True)
        tmp = self.workdir / "tmp"
        tmp.mkdir(parents=True, exist_ok=True)
        env = {
            "PATH": f"{self.kubectl.parent}:{os.environ.get('PATH', '/usr/bin:/bin')}",
            "HOME": str(home),
            "LANG": "C.UTF-8",
            "TMPDIR": str(tmp),
            "KUBECONFIG": str(self.server.kubeconfig),
        }
        if extra_env:
            env.update(extra_env)
        return env

    def run_kubectl(
        self,
        *args: str,
        stdin: str | dict | None = None,
        extra_env: dict[str, str] | None = None,
        timeout: float = 30,
    ) -> subprocess.CompletedProcess[str]:
        cmd = [
            str(self.kubectl),
            f"--kubeconfig={self.server.kubeconfig}",
            f"--cache-dir={self.shared_cache}",
            *args,
        ]
        if stdin is None:
            input_text = None
        elif isinstance(stdin, str):
            input_text = stdin
        else:
            input_text = json.dumps(stdin)
        rc, out, err = run_in_group(cmd, input_text, timeout, self._env(extra_env), self.workdir)
        if rc is None:
            return subprocess.CompletedProcess(cmd, 124, out, err + f"\n<timed out after {timeout}s>")
        return subprocess.CompletedProcess(cmd, rc, out, err)

    def _expect_patch_request(
        self,
        reqs: list[dict],
        *,
        path: str,
        content_type: str,
        statuses: tuple[int, ...] = (200,),
        context: str = "",
    ) -> dict:
        matches = [
            q
            for q in reqs
            if q["method"] == "PATCH"
            and urlsplit(q["target"]).path == path
            and q.get("request_content_type") == content_type
            and q["status"] in statuses
        ]
        prefix = f"{context}: " if context else ""
        expect(
            bool(matches),
            f"{prefix}expected PATCH {path} with Content-Type {content_type!r} and status in {statuses}, got: {reqs}",
        )
        return matches[-1]

    def _setup_namespace(self) -> None:
        r_ns = self.run_kubectl("create", "namespace", self.ns)
        expect(r_ns.returncode == 0, f"create namespace {self.ns} failed: {r_ns.stderr}")
        r_sa = self.run_kubectl("create", "serviceaccount", "default", "-n", self.ns)
        expect(r_sa.returncode == 0, f"create default SA in {self.ns} failed: {r_sa.stderr}")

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

    # ---- Targeted exit-criteria tests --------------------------------------

    def test_01_json_patch_and_test_op_atomicity(self) -> str:
        self._setup_namespace()
        rc = self.run_kubectl(
            "create",
            "-n",
            self.ns,
            "-f",
            "-",
            "-o",
            "json",
            stdin=_cm("cm-json", {"a": "1", "b": "2", "keep": "yes"}),
        )
        expect(rc.returncode == 0, f"create cm-json failed: {rc.stderr}")
        orig = json.loads(rc.stdout)
        rv0 = orig["metadata"]["resourceVersion"]

        # 1. JSON Patch add + replace + remove + passing test op.
        ops_ok = [
            {"op": "test", "path": "/data/a", "value": "1"},
            {"op": "add", "path": "/data/c", "value": "3"},
            {"op": "replace", "path": "/data/a", "value": "10"},
            {"op": "remove", "path": "/data/b"},
        ]
        self.server.clear_requests()
        rp = self.run_kubectl(
            "patch",
            "configmap",
            "cm-json",
            "-n",
            self.ns,
            "--type=json",
            "-p",
            json.dumps(ops_ok),
            "-o",
            "json",
        )
        expect(rp.returncode == 0, f"json patch failed: {rp.stderr}")
        after = json.loads(rp.stdout)
        rv1 = after["metadata"]["resourceVersion"]
        expect(after["data"] == {"a": "10", "c": "3", "keep": "yes"}, after)
        expect(int(rv1) > int(rv0), f"expected RV bump: {rv0} -> {rv1}")
        self._expect_patch_request(
            self.server.get_requests(),
            path=f"/api/v1/namespaces/{self.ns}/configmaps/cm-json",
            content_type=CT_JSON_PATCH,
            statuses=(200,),
            context="json patch ok",
        )

        # 2. Failing `test` op followed by a mutation must fail with 422/409
        #    and leave both data and resourceVersion completely untouched.
        ops_fail = [
            {"op": "test", "path": "/data/a", "value": "mismatch"},
            {"op": "replace", "path": "/data/a", "value": "must-not-apply"},
        ]
        self.server.clear_requests()
        rf = self.run_kubectl(
            "patch",
            "configmap",
            "cm-json",
            "-n",
            self.ns,
            "--type=json",
            "-p",
            json.dumps(ops_fail),
        )
        expect(rf.returncode != 0, f"failing json test op unexpectedly succeeded: {rf.stdout!r}")
        expect(
            "invalid" in rf.stderr.lower() or "test" in rf.stderr.lower(),
            f"expected invalid/test error in stderr, got: {rf.stderr!r}",
        )
        req_fail = self._expect_patch_request(
            self.server.get_requests(),
            path=f"/api/v1/namespaces/{self.ns}/configmaps/cm-json",
            content_type=CT_JSON_PATCH,
            statuses=(422, 409),
            context="json patch failing test op",
        )
        rg = self.run_kubectl("get", "configmap", "cm-json", "-n", self.ns, "-o", "json")
        expect(rg.returncode == 0, rg.stderr)
        unchanged = json.loads(rg.stdout)
        expect(unchanged["data"] == {"a": "10", "c": "3", "keep": "yes"}, unchanged)
        expect(
            unchanged["metadata"]["resourceVersion"] == rv1,
            f"failing test op mutated RV: {rv1} -> {unchanged['metadata']['resourceVersion']}",
        )

        # 3. Removing a nonexistent path must fail with 422 without mutation.
        self.server.clear_requests()
        rbad = self.run_kubectl(
            "patch",
            "configmap",
            "cm-json",
            "-n",
            self.ns,
            "--type=json",
            "-p",
            '[{"op":"remove","path":"/data/does-not-exist"}]',
        )
        expect(rbad.returncode != 0, "json patch bad remove path unexpectedly succeeded")
        self._expect_patch_request(
            self.server.get_requests(),
            path=f"/api/v1/namespaces/{self.ns}/configmaps/cm-json",
            content_type=CT_JSON_PATCH,
            statuses=(422,),
            context="json patch bad path",
        )
        return f"add/replace/remove/test OK; failed test -> HTTP {req_fail['status']} without mutation"

    def test_02_merge_patch_nested_and_null_deletion(self) -> str:
        rc = self.run_kubectl(
            "create",
            "-n",
            self.ns,
            "-f",
            "-",
            "-o",
            "json",
            stdin=_cm(
                "cm-merge",
                {"a": "1", "b": "2", "keep": "still"},
                labels={"tier": "web", "env": "dev"},
                annotations={"note": "init", "drop": "me"},
            ),
        )
        expect(rc.returncode == 0, f"create cm-merge failed: {rc.stderr}")

        patch_doc = {
            "metadata": {
                "labels": {"env": "prod", "tier": None, "added": "yes"},
                "annotations": {"drop": None, "rev": "2"},
            },
            "data": {"b": None, "c": "3"},
        }
        self.server.clear_requests()
        rp = self.run_kubectl(
            "patch",
            "configmap",
            "cm-merge",
            "-n",
            self.ns,
            "--type=merge",
            "-p",
            json.dumps(patch_doc),
            "-o",
            "json",
        )
        expect(rp.returncode == 0, f"merge patch failed: {rp.stderr}")
        out = json.loads(rp.stdout)
        expect(out["data"] == {"a": "1", "c": "3", "keep": "still"}, out["data"])
        expect(out["metadata"].get("labels") == {"env": "prod", "added": "yes"}, out["metadata"])
        anns = out["metadata"].get("annotations") or {}
        expect(anns.get("note") == "init" and anns.get("rev") == "2" and "drop" not in anns, anns)
        self._expect_patch_request(
            self.server.get_requests(),
            path=f"/api/v1/namespaces/{self.ns}/configmaps/cm-merge",
            content_type=CT_MERGE_PATCH,
            statuses=(200,),
            context="merge patch configmap",
        )

        # Merge patch replaces lists wholesale on Deployment containers.
        rd = self.run_kubectl(
            "create",
            "-n",
            self.ns,
            "-f",
            "-",
            stdin=_deployment(
                "dep-merge",
                replicas=1,
                containers=[
                    {"name": "web", "image": "nginx:1.27-alpine"},
                    {"name": "sidecar", "image": "registry.k8s.io/pause:3.9"},
                ],
            ),
        )
        expect(rd.returncode == 0, f"create dep-merge failed: {rd.stderr}")
        self.server.clear_requests()
        rpm = self.run_kubectl(
            "patch",
            "deployment",
            "dep-merge",
            "-n",
            self.ns,
            "--type=merge",
            "-p",
            '{"spec":{"template":{"spec":{"containers":[{"name":"only","image":"registry.k8s.io/pause:3.10"}]}}}}',
            "-o",
            "json",
        )
        expect(rpm.returncode == 0, f"merge patch deployment failed: {rpm.stderr}")
        cs = json.loads(rpm.stdout)["spec"]["template"]["spec"]["containers"]
        expect(len(cs) == 1 and cs[0]["name"] == "only", cs)
        self._expect_patch_request(
            self.server.get_requests(),
            path=f"/apis/apps/v1/namespaces/{self.ns}/deployments/dep-merge",
            content_type=CT_MERGE_PATCH,
            statuses=(200,),
            context="merge patch deployment",
        )
        return "nested map merge + null key deletion + list replacement OK"

    def test_03_strategic_merge_patch_deployment_and_pod(self) -> str:
        # 1. Deployment: merge containers by `name`, nested `env` merge by `name`,
        #    and `$patch: delete` directive.
        rd = self.run_kubectl(
            "create",
            "-n",
            self.ns,
            "-f",
            "-",
            stdin=_deployment(
                "dep-smp",
                replicas=1,
                containers=[
                    {
                        "name": "app",
                        "image": "registry.k8s.io/pause:3.10.1",
                        "env": [{"name": "BASE", "value": "1"}],
                    }
                ],
            ),
        )
        expect(rd.returncode == 0, f"create dep-smp failed: {rd.stderr}")

        # Add sidecar via strategic merge patch -> merges by name (patch entry first).
        self.server.clear_requests()
        r_add = self.run_kubectl(
            "patch",
            "deployment",
            "dep-smp",
            "-n",
            self.ns,
            "--type=strategic",
            "-p",
            '{"spec":{"template":{"spec":{"containers":[{"name":"sidecar","image":"registry.k8s.io/pause:3.9"}]}}}}',
            "-o",
            "json",
        )
        expect(r_add.returncode == 0, f"strategic add container failed: {r_add.stderr}")
        cs_add = json.loads(r_add.stdout)["spec"]["template"]["spec"]["containers"]
        expect([c["name"] for c in cs_add] == ["sidecar", "app"], f"unexpected container order: {cs_add}")
        self._expect_patch_request(
            self.server.get_requests(),
            path=f"/apis/apps/v1/namespaces/{self.ns}/deployments/dep-smp",
            content_type=CT_STRATEGIC_PATCH,
            statuses=(200,),
            context="strategic add container",
        )

        # Update `app` image + add env var via SMP without clobbering `sidecar` or `BASE=1`.
        self.server.clear_requests()
        r_upd = self.run_kubectl(
            "patch",
            "deployment",
            "dep-smp",
            "-n",
            self.ns,
            "--type=strategic",
            "-p",
            '{"spec":{"template":{"spec":{"containers":[{"name":"app","image":"registry.k8s.io/pause:3.10","env":[{"name":"EXTRA","value":"2"}]}]}}}}',
            "-o",
            "json",
        )
        expect(r_upd.returncode == 0, f"strategic update container failed: {r_upd.stderr}")
        cs_upd = {c["name"]: c for c in json.loads(r_upd.stdout)["spec"]["template"]["spec"]["containers"]}
        expect(set(cs_upd) == {"sidecar", "app"}, cs_upd)
        expect(cs_upd["app"]["image"] == "registry.k8s.io/pause:3.10", cs_upd["app"])
        expect(cs_upd["sidecar"]["image"] == "registry.k8s.io/pause:3.9", cs_upd["sidecar"])
        app_env = {e["name"]: e["value"] for e in cs_upd["app"].get("env", [])}
        expect(app_env == {"BASE": "1", "EXTRA": "2"}, app_env)
        self._expect_patch_request(
            self.server.get_requests(),
            path=f"/apis/apps/v1/namespaces/{self.ns}/deployments/dep-smp",
            content_type=CT_STRATEGIC_PATCH,
            statuses=(200,),
            context="strategic update container",
        )

        # Delete `sidecar` with `$patch: delete`.
        self.server.clear_requests()
        r_del = self.run_kubectl(
            "patch",
            "deployment",
            "dep-smp",
            "-n",
            self.ns,
            "--type=strategic",
            "-p",
            '{"spec":{"template":{"spec":{"containers":[{"name":"sidecar","$patch":"delete"}]}}}}',
            "-o",
            "json",
        )
        expect(r_del.returncode == 0, f"strategic $patch:delete failed: {r_del.stderr}")
        cs_del = json.loads(r_del.stdout)["spec"]["template"]["spec"]["containers"]
        expect(len(cs_del) == 1 and cs_del[0]["name"] == "app", cs_del)
        self._expect_patch_request(
            self.server.get_requests(),
            path=f"/apis/apps/v1/namespaces/{self.ns}/deployments/dep-smp",
            content_type=CT_STRATEGIC_PATCH,
            statuses=(200,),
            context="strategic $patch:delete",
        )

        # 2. Pod: strategic merge patch updates one container image by `name`
        #    while preserving sibling container untouched.
        rp_cr = self.run_kubectl(
            "create",
            "-n",
            self.ns,
            "-f",
            "-",
            stdin=_pod(
                "pod-smp",
                containers=[
                    {"name": "main", "image": "registry.k8s.io/pause:3.9"},
                    {"name": "helper", "image": "registry.k8s.io/pause:3.9"},
                ],
            ),
        )
        expect(rp_cr.returncode == 0, f"create pod-smp failed: {rp_cr.stderr}")

        self.server.clear_requests()
        rp_upd = self.run_kubectl(
            "patch",
            "pod",
            "pod-smp",
            "-n",
            self.ns,
            "--type=strategic",
            "-p",
            '{"spec":{"containers":[{"name":"main","image":"registry.k8s.io/pause:3.10.1"}]}}',
            "-o",
            "json",
        )
        expect(rp_upd.returncode == 0, f"strategic patch pod failed: {rp_upd.stderr}")
        pcs = {c["name"]: c["image"] for c in json.loads(rp_upd.stdout)["spec"]["containers"]}
        expect(
            pcs == {"main": "registry.k8s.io/pause:3.10.1", "helper": "registry.k8s.io/pause:3.9"},
            pcs,
        )
        self._expect_patch_request(
            self.server.get_requests(),
            path=f"/api/v1/namespaces/{self.ns}/pods/pod-smp",
            content_type=CT_STRATEGIC_PATCH,
            statuses=(200,),
            context="strategic patch pod",
        )
        return "Deployment merge-by-name + nested env + $patch:delete + Pod container merge OK"

    def test_04_edit_roundtrip_invalid_and_conflict_retry(self) -> str:
        rc = self.run_kubectl(
            "create",
            "-n",
            self.ns,
            "-f",
            "-",
            "-o",
            "json",
            stdin=_cm("cm-edit", {"a": "init"}),
        )
        expect(rc.returncode == 0, f"create cm-edit failed: {rc.stderr}")
        rv0 = json.loads(rc.stdout)["metadata"]["resourceVersion"]
        editor_cmd = f"{sys.executable} {self.editor_path}"

        # 1. Clean edit round-trip mutates server and bumps RV.
        self.server.clear_requests()
        re1 = self.run_kubectl(
            "edit",
            "configmap",
            "cm-edit",
            "-n",
            self.ns,
            "-o",
            "json",
            extra_env={"KUBE_EDITOR": f"{editor_cmd} set a edited"},
        )
        expect(re1.returncode == 0, f"clean edit failed: {re1.stderr}")
        doc1 = json.loads(re1.stdout)
        rv1 = doc1["metadata"]["resourceVersion"]
        expect(doc1["data"] == {"a": "edited"}, doc1)
        expect(int(rv1) > int(rv0), f"expected RV bump: {rv0} -> {rv1}")
        self._expect_patch_request(
            self.server.get_requests(),
            path=f"/api/v1/namespaces/{self.ns}/configmaps/cm-edit",
            content_type=CT_STRATEGIC_PATCH,
            statuses=(200,),
            context="clean edit patch",
        )

        # 2. No-op edit cancels cleanly without sending a mutating PATCH/PUT.
        self.server.clear_requests()
        re_noop = self.run_kubectl(
            "edit",
            "configmap",
            "cm-edit",
            "-n",
            self.ns,
            "-o",
            "json",
            extra_env={"KUBE_EDITOR": f"{editor_cmd} noop"},
        )
        expect(re_noop.returncode == 0, f"noop edit failed: {re_noop.stderr}")
        expect("Edit cancelled, no changes made." in re_noop.stderr, re_noop.stderr)
        expect(
            not any(q["method"] in ("PATCH", "PUT") for q in self.server.get_requests()),
            f"noop edit unexpectedly sent write request: {self.server.get_requests()}",
        )

        # 3. Invalid edit triggers server 422 -> kubectl re-opens editor -> 2nd save succeeds.
        cnt_inv = self.workdir / "edit-count-invalid-then"
        if cnt_inv.exists():
            cnt_inv.unlink()
        self.server.clear_requests()
        re_inv = self.run_kubectl(
            "edit",
            "configmap",
            "cm-edit",
            "-n",
            self.ns,
            "-o",
            "json",
            extra_env={"KUBE_EDITOR": f"{editor_cmd} invalid-then a retried-valid"},
        )
        expect(re_inv.returncode == 0, f"invalid-then edit failed: {re_inv.stderr}")
        expect(json.loads(re_inv.stdout)["data"]["a"] == "retried-valid", re_inv.stdout)
        expect('configmaps "cm-edit" is invalid' in re_inv.stderr, re_inv.stderr)
        expect(cnt_inv.exists() and int(cnt_inv.read_text()) == 2, f"expected 2 editor opens for invalid-then")
        inv_reqs = self.server.get_requests()
        self._expect_patch_request(
            inv_reqs,
            path=f"/api/v1/namespaces/{self.ns}/configmaps/cm-edit",
            content_type=CT_STRATEGIC_PATCH,
            statuses=(422,),
            context="edit invalid first attempt",
        )
        self._expect_patch_request(
            inv_reqs,
            path=f"/api/v1/namespaces/{self.ns}/configmaps/cm-edit",
            content_type=CT_STRATEGIC_PATCH,
            statuses=(200,),
            context="edit valid retry attempt",
        )

        # 4. Concurrent mutation behind kubectl edit's back -> server returns
        #    409 Conflict (verified via /requests), concurrent write is preserved,
        #    and retry edit on updated RV succeeds cleanly!
        cnt_conc = self.workdir / "edit-count-concurrent-conflict"
        if cnt_conc.exists():
            cnt_conc.unlink()
        conc_editor = (
            f"{editor_cmd} concurrent-conflict "
            f"{self.kubectl} {self.server.kubeconfig} {self.shared_cache} "
            f"{self.ns} cm-edit concurrent from-other-writer b from-edit-retry"
        )
        self.server.clear_requests()
        re_conf = self.run_kubectl(
            "edit",
            "configmap",
            "cm-edit",
            "-n",
            self.ns,
            "-o",
            "json",
            extra_env={"KUBE_EDITOR": conc_editor},
        )
        expect(re_conf.returncode != 0, f"concurrent conflict edit unexpectedly succeeded: {re_conf.stdout!r}")
        expect("the object has been modified" in re_conf.stderr, f"expected 409 stderr: {re_conf.stderr!r}")
        expect("kubectl replace -f" in re_conf.stderr, f"expected fallback replace hint: {re_conf.stderr!r}")
        conf_reqs = self.server.get_requests()
        # Both the concurrent merge patch (200) and the conflicted edit strategic patch (409) hit the server.
        self._expect_patch_request(
            conf_reqs,
            path=f"/api/v1/namespaces/{self.ns}/configmaps/cm-edit",
            content_type=CT_MERGE_PATCH,
            statuses=(200,),
            context="concurrent side-channel patch",
        )
        self._expect_patch_request(
            conf_reqs,
            path=f"/api/v1/namespaces/{self.ns}/configmaps/cm-edit",
            content_type=CT_STRATEGIC_PATCH,
            statuses=(409,),
            context="conflicted edit patch",
        )

        # Verify concurrent write survived and conflicted edit did NOT apply.
        rg_mid = self.run_kubectl("get", "configmap", "cm-edit", "-n", self.ns, "-o", "json")
        expect(rg_mid.returncode == 0, rg_mid.stderr)
        mid_doc = json.loads(rg_mid.stdout)
        expect(
            mid_doc["data"] == {"a": "retried-valid", "concurrent": "from-other-writer"},
            mid_doc["data"],
        )
        rv_mid = mid_doc["metadata"]["resourceVersion"]

        # Retry `kubectl edit` on the updated RV: applies `b=from-edit-retry` while
        # preserving `concurrent=from-other-writer`.
        self.server.clear_requests()
        re_retry = self.run_kubectl(
            "edit",
            "configmap",
            "cm-edit",
            "-n",
            self.ns,
            "-o",
            "json",
            extra_env={"KUBE_EDITOR": f"{editor_cmd} set b from-edit-retry"},
        )
        expect(re_retry.returncode == 0, f"retry edit after conflict failed: {re_retry.stderr}")
        final_doc = json.loads(re_retry.stdout)
        expect(
            final_doc["data"]
            == {"a": "retried-valid", "concurrent": "from-other-writer", "b": "from-edit-retry"},
            final_doc["data"],
        )
        expect(
            int(final_doc["metadata"]["resourceVersion"]) > int(rv_mid),
            f"expected RV bump on retry: {rv_mid} -> {final_doc['metadata']['resourceVersion']}",
        )
        self._expect_patch_request(
            self.server.get_requests(),
            path=f"/api/v1/namespaces/{self.ns}/configmaps/cm-edit",
            content_type=CT_STRATEGIC_PATCH,
            statuses=(200,),
            context="retry edit after conflict",
        )
        return "clean edit + noop + 422 re-open retry + concurrent 409 conflict & updated-RV retry OK"

    def test_05_subresource_status_and_scale(self) -> str:
        # 1. Deployment /status subresource (merge + json) and main-resource isolation.
        rd = self.run_kubectl(
            "create",
            "-n",
            self.ns,
            "-f",
            "-",
            "-o",
            "json",
            stdin=_deployment("dep-sub", replicas=2),
        )
        expect(rd.returncode == 0, f"create dep-sub failed: {rd.stderr}")
        dep0 = json.loads(rd.stdout)
        gen0 = dep0["metadata"].get("generation")
        expect(gen0 == 1, f"expected initial generation=1, got {gen0}")

        # --subresource=status --type=merge updates .status ONLY; ignores .spec & preserves generation.
        self.server.clear_requests()
        rs_merge = self.run_kubectl(
            "patch",
            "deployment",
            "dep-sub",
            "-n",
            self.ns,
            "--subresource=status",
            "--type=merge",
            "-p",
            '{"spec":{"replicas":99},"status":{"replicas":2,"readyReplicas":2,"availableReplicas":2,"observedGeneration":1}}',
            "-o",
            "json",
        )
        expect(rs_merge.returncode == 0, f"patch deployment status (merge) failed: {rs_merge.stderr}")
        dep_s1 = json.loads(rs_merge.stdout)
        expect(
            dep_s1.get("spec") == dep0.get("spec"),
            f"status patch mutated or dropped spec fields: before={dep0.get('spec')} after={dep_s1.get('spec')}",
        )
        expect(dep_s1["metadata"]["generation"] == 1, f"status patch bumped generation: {dep_s1['metadata']}")
        expect(
            dep_s1.get("status", {}).get("replicas") == 2
            and dep_s1.get("status", {}).get("readyReplicas") == 2
            and dep_s1.get("status", {}).get("availableReplicas") == 2
            and dep_s1.get("status", {}).get("observedGeneration") == 1,
            dep_s1.get("status"),
        )
        self._expect_patch_request(
            self.server.get_requests(),
            path=f"/apis/apps/v1/namespaces/{self.ns}/deployments/dep-sub/status",
            content_type=CT_MERGE_PATCH,
            statuses=(200,),
            context="deployment /status merge patch",
        )

        # Invalid status update (`availableReplicas > readyReplicas`) must fail with 422.
        self.server.clear_requests()
        rs_bad = self.run_kubectl(
            "patch",
            "deployment",
            "dep-sub",
            "-n",
            self.ns,
            "--subresource=status",
            "--type=json",
            "-p",
            '[{"op":"replace","path":"/status/readyReplicas","value":1}]',
        )
        expect(rs_bad.returncode != 0 and "availableReplicas" in rs_bad.stderr, rs_bad.stderr)
        self._expect_patch_request(
            self.server.get_requests(),
            path=f"/apis/apps/v1/namespaces/{self.ns}/deployments/dep-sub/status",
            content_type=CT_JSON_PATCH,
            statuses=(422,),
            context="deployment /status invalid availableReplicas > readyReplicas",
        )

        # --subresource=status --type=json updates .status ONLY; ignores .spec & preserves generation.
        self.server.clear_requests()
        rs_json = self.run_kubectl(
            "patch",
            "deployment",
            "dep-sub",
            "-n",
            self.ns,
            "--subresource=status",
            "--type=json",
            "-p",
            '[{"op":"replace","path":"/status/availableReplicas","value":1},{"op":"replace","path":"/status/readyReplicas","value":1},{"op":"replace","path":"/spec/replicas","value":77}]',
            "-o",
            "json",
        )
        expect(rs_json.returncode == 0, f"patch deployment status (json) failed: {rs_json.stderr}")
        dep_s2 = json.loads(rs_json.stdout)
        expect(
            dep_s2.get("spec") == dep_s1.get("spec"),
            f"json status patch mutated or dropped spec fields: before={dep_s1.get('spec')} after={dep_s2.get('spec')}",
        )
        expect(dep_s2["metadata"]["generation"] == 1, f"json status patch bumped generation: {dep_s2['metadata']}")
        expected_dep_s2_status = {
            **(dep_s1.get("status") or {}),
            "readyReplicas": 1,
            "availableReplicas": 1,
        }
        expect(
            dep_s2.get("status") == expected_dep_s2_status,
            f"json status patch mutated or dropped status fields: expected={expected_dep_s2_status} got={dep_s2.get('status')}",
        )
        self._expect_patch_request(
            self.server.get_requests(),
            path=f"/apis/apps/v1/namespaces/{self.ns}/deployments/dep-sub/status",
            content_type=CT_JSON_PATCH,
            statuses=(200,),
            context="deployment /status json patch",
        )

        # Main-resource patch updates .spec + bumps generation, and MUST NOT overwrite or drop .status!
        self.server.clear_requests()
        rm_dep = self.run_kubectl(
            "patch",
            "deployment",
            "dep-sub",
            "-n",
            self.ns,
            "--type=merge",
            "-p",
            '{"spec":{"replicas":4},"status":{"readyReplicas":0,"availableReplicas":0}}',
            "-o",
            "json",
        )
        expect(rm_dep.returncode == 0, f"main patch deployment failed: {rm_dep.stderr}")
        dep_m = json.loads(rm_dep.stdout)
        expected_dep_m_spec = {**(dep_s2.get("spec") or {}), "replicas": 4}
        expect(
            dep_m.get("spec") == expected_dep_m_spec,
            f"main patch mutated or dropped unrelated spec fields: expected={expected_dep_m_spec} got={dep_m.get('spec')}",
        )
        expect(dep_m["metadata"]["generation"] == 2, dep_m["metadata"])
        expect(
            dep_m.get("status") == dep_s2.get("status"),
            f"main patch overwrote or dropped status fields: before={dep_s2.get('status')} after={dep_m.get('status')}",
        )
        self._expect_patch_request(
            self.server.get_requests(),
            path=f"/apis/apps/v1/namespaces/{self.ns}/deployments/dep-sub",
            content_type=CT_MERGE_PATCH,
            statuses=(200,),
            context="deployment main merge patch",
        )

        # 2. Pod /status subresource (merge + json) and main-resource isolation.
        rp_cr = self.run_kubectl("create", "-n", self.ns, "-f", "-", "-o", "json", stdin=_pod("pod-sub"))
        expect(rp_cr.returncode == 0, f"create pod-sub failed: {rp_cr.stderr}")
        pod0 = json.loads(rp_cr.stdout)

        self.server.clear_requests()
        rps = self.run_kubectl(
            "patch",
            "pod",
            "pod-sub",
            "-n",
            self.ns,
            "--subresource=status",
            "--type=merge",
            "-p",
            '{"spec":{"activeDeadlineSeconds":60},"status":{"phase":"Running","podIP":"10.0.0.42"}}',
            "-o",
            "json",
        )
        expect(rps.returncode == 0, f"patch pod status failed: {rps.stderr}")
        pod_s = json.loads(rps.stdout)
        expect(pod_s["status"].get("phase") == "Running" and pod_s["status"].get("podIP") == "10.0.0.42", pod_s["status"])
        expect(
            pod_s.get("spec") == pod0.get("spec"),
            f"pod status patch mutated or dropped spec fields: before={pod0.get('spec')} after={pod_s.get('spec')}",
        )
        self._expect_patch_request(
            self.server.get_requests(),
            path=f"/api/v1/namespaces/{self.ns}/pods/pod-sub/status",
            content_type=CT_MERGE_PATCH,
            statuses=(200,),
            context="pod /status merge patch",
        )

        # Pod /status --type=json updates .status.message without touching .spec or other .status fields.
        self.server.clear_requests()
        rps_json = self.run_kubectl(
            "patch",
            "pod",
            "pod-sub",
            "-n",
            self.ns,
            "--subresource=status",
            "--type=json",
            "-p",
            '[{"op":"add","path":"/status/message","value":"healthy"}]',
            "-o",
            "json",
        )
        expect(rps_json.returncode == 0, f"patch pod status (json) failed: {rps_json.stderr}")
        pod_sj = json.loads(rps_json.stdout)
        expect(
            pod_sj.get("spec") == pod_s.get("spec"),
            f"pod json status patch mutated or dropped spec fields: before={pod_s.get('spec')} after={pod_sj.get('spec')}",
        )
        expected_pod_sj_status = {**(pod_s.get("status") or {}), "message": "healthy"}
        expect(
            pod_sj.get("status") == expected_pod_sj_status,
            f"pod json status patch mutated or dropped status fields: expected={expected_pod_sj_status} got={pod_sj.get('status')}",
        )
        self._expect_patch_request(
            self.server.get_requests(),
            path=f"/api/v1/namespaces/{self.ns}/pods/pod-sub/status",
            content_type=CT_JSON_PATCH,
            statuses=(200,),
            context="pod /status json patch",
        )

        # Main-resource pod patch preserves full .spec and full .status snapshot.
        rpm_pod = self.run_kubectl(
            "patch",
            "pod",
            "pod-sub",
            "-n",
            self.ns,
            "--type=merge",
            "-p",
            '{"metadata":{"labels":{"touched":"yes"}},"status":{"phase":"Failed"}}',
            "-o",
            "json",
        )
        expect(rpm_pod.returncode == 0, f"main patch pod failed: {rpm_pod.stderr}")
        pod_m = json.loads(rpm_pod.stdout)
        expect(pod_m["metadata"].get("labels", {}).get("touched") == "yes", pod_m["metadata"])
        expect(
            pod_m.get("spec") == pod_sj.get("spec"),
            f"main pod patch mutated or dropped spec fields: before={pod_sj.get('spec')} after={pod_m.get('spec')}",
        )
        expect(
            pod_m.get("status") == pod_sj.get("status"),
            f"main pod patch overwrote or dropped status fields: before={pod_sj.get('status')} after={pod_m.get('status')}",
        )

        # 3. Deployment /scale subresource (merge + json), verifying full .spec and .status preservation.
        self.server.clear_requests()
        rsc1 = self.run_kubectl(
            "patch",
            "deployment",
            "dep-sub",
            "-n",
            self.ns,
            "--subresource=scale",
            "--type=merge",
            "-p",
            '{"spec":{"replicas":5}}',
            "-o",
            "json",
        )
        expect(rsc1.returncode == 0, f"patch scale merge failed: {rsc1.stderr}")
        sc1 = json.loads(rsc1.stdout)
        expect(sc1["kind"] == "Scale" and sc1["apiVersion"] == "autoscaling/v1" and sc1["spec"]["replicas"] == 5, sc1)
        self._expect_patch_request(
            self.server.get_requests(),
            path=f"/apis/apps/v1/namespaces/{self.ns}/deployments/dep-sub/scale",
            content_type=CT_MERGE_PATCH,
            statuses=(200,),
            context="deployment /scale merge patch",
        )
        rg_dep1 = self.run_kubectl("get", "deployment", "dep-sub", "-n", self.ns, "-o", "json")
        expect(rg_dep1.returncode == 0, f"get deployment after /scale merge failed: {rg_dep1.stderr}")
        dep_sc1 = json.loads(rg_dep1.stdout)
        expected_dep_sc1_spec = {**(dep_m.get("spec") or {}), "replicas": 5}
        expect(
            dep_sc1.get("spec") == expected_dep_sc1_spec,
            f"/scale merge patch mutated or dropped spec fields: expected={expected_dep_sc1_spec} got={dep_sc1.get('spec')}",
        )
        expect(
            dep_sc1.get("status") == dep_m.get("status"),
            f"/scale merge patch mutated or dropped status fields: before={dep_m.get('status')} after={dep_sc1.get('status')}",
        )

        self.server.clear_requests()
        rsc2 = self.run_kubectl(
            "patch",
            "deployment",
            "dep-sub",
            "-n",
            self.ns,
            "--subresource=scale",
            "--type=json",
            "-p",
            '[{"op":"replace","path":"/spec/replicas","value":3}]',
            "-o",
            "json",
        )
        expect(rsc2.returncode == 0, f"patch scale json failed: {rsc2.stderr}")
        expect(json.loads(rsc2.stdout)["spec"]["replicas"] == 3, rsc2.stdout)
        self._expect_patch_request(
            self.server.get_requests(),
            path=f"/apis/apps/v1/namespaces/{self.ns}/deployments/dep-sub/scale",
            content_type=CT_JSON_PATCH,
            statuses=(200,),
            context="deployment /scale json patch",
        )
        rg_dep2 = self.run_kubectl("get", "deployment", "dep-sub", "-n", self.ns, "-o", "json")
        expect(rg_dep2.returncode == 0, f"get deployment after /scale json failed: {rg_dep2.stderr}")
        dep_sc2 = json.loads(rg_dep2.stdout)
        expected_dep_sc2_spec = {**(dep_sc1.get("spec") or {}), "replicas": 3}
        expect(
            dep_sc2.get("spec") == expected_dep_sc2_spec,
            f"/scale json patch mutated or dropped spec fields: expected={expected_dep_sc2_spec} got={dep_sc2.get('spec')}",
        )
        expect(
            dep_sc2.get("status") == dep_sc1.get("status"),
            f"/scale json patch mutated or dropped status fields: before={dep_sc1.get('status')} after={dep_sc2.get('status')}",
        )
        return "Deployment & Pod /status (merge+json, spec/generation isolated) + main status isolation + /scale OK"

    def test_06_label_annotate_and_set(self) -> str:
        rc = self.run_kubectl(
            "create",
            "-n",
            self.ns,
            "-f",
            "-",
            stdin=_cm("cm-meta", {"k": "v"}),
        )
        expect(rc.returncode == 0, f"create cm-meta failed: {rc.stderr}")

        # --- kubectl label ---
        rl1 = self.run_kubectl("label", "configmap", "cm-meta", "-n", self.ns, "tier=web", "env=staging")
        expect(rl1.returncode == 0 and "configmap/cm-meta labeled" in rl1.stdout, f"out={rl1.stdout!r} err={rl1.stderr!r}")

        rl_conf = self.run_kubectl("label", "configmap", "cm-meta", "-n", self.ns, "tier=db")
        expect(rl_conf.returncode != 0 and "--overwrite is false" in rl_conf.stderr, rl_conf.stderr)

        rl_ov = self.run_kubectl("label", "configmap", "cm-meta", "-n", self.ns, "tier=db", "--overwrite")
        expect(rl_ov.returncode == 0 and "configmap/cm-meta labeled" in rl_ov.stdout, f"out={rl_ov.stdout!r} err={rl_ov.stderr!r}")

        rl_list = self.run_kubectl("label", "configmap", "cm-meta", "-n", self.ns, "--list")
        expect(rl_list.returncode == 0 and "tier=db" in rl_list.stdout and "env=staging" in rl_list.stdout, rl_list.stdout)

        rl_stale = self.run_kubectl(
            "label", "configmap", "cm-meta", "-n", self.ns, "tier=stale", "--overwrite", "--resource-version=1"
        )
        expect(rl_stale.returncode != 0 and "the object has been modified" in rl_stale.stderr, rl_stale.stderr)

        rl_rm = self.run_kubectl("label", "configmap", "cm-meta", "-n", self.ns, "tier-")
        expect(rl_rm.returncode == 0 and "configmap/cm-meta unlabeled" in rl_rm.stdout, f"out={rl_rm.stdout!r} err={rl_rm.stderr!r}")
        rg_l = self.run_kubectl("get", "configmap", "cm-meta", "-n", self.ns, "-o", "json")
        expect(rg_l.returncode == 0 and json.loads(rg_l.stdout)["metadata"].get("labels") == {"env": "staging"}, rg_l.stdout)

        # --- kubectl annotate ---
        ra1 = self.run_kubectl("annotate", "configmap", "cm-meta", "-n", self.ns, "note=hello", "owner=team-a")
        expect(ra1.returncode == 0 and "configmap/cm-meta annotated" in ra1.stdout, f"out={ra1.stdout!r} err={ra1.stderr!r}")

        ra_conf = self.run_kubectl("annotate", "configmap", "cm-meta", "-n", self.ns, "note=world")
        expect(ra_conf.returncode != 0 and "--overwrite is false" in ra_conf.stderr, ra_conf.stderr)

        ra_ov = self.run_kubectl("annotate", "configmap", "cm-meta", "-n", self.ns, "note=bye", "--overwrite")
        expect(ra_ov.returncode == 0 and "configmap/cm-meta annotated" in ra_ov.stdout, f"out={ra_ov.stdout!r} err={ra_ov.stderr!r}")

        ra_stale = self.run_kubectl(
            "annotate", "configmap", "cm-meta", "-n", self.ns, "note=stale", "--overwrite", "--resource-version=1"
        )
        expect(ra_stale.returncode != 0 and "the object has been modified" in ra_stale.stderr, ra_stale.stderr)

        ra_rm = self.run_kubectl("annotate", "configmap", "cm-meta", "-n", self.ns, "note-")
        expect(ra_rm.returncode == 0 and "configmap/cm-meta annotated" in ra_rm.stdout, f"out={ra_rm.stdout!r} err={ra_rm.stderr!r}")
        rg_a = self.run_kubectl("get", "configmap", "cm-meta", "-n", self.ns, "-o", "json")
        anns = json.loads(rg_a.stdout)["metadata"].get("annotations") or {}
        expect("note" not in anns and anns.get("owner") == "team-a", anns)

        # --- kubectl set image / env / resources ---
        rd = self.run_kubectl(
            "create",
            "-n",
            self.ns,
            "-f",
            "-",
            stdin=_deployment(
                "dep-set",
                replicas=1,
                containers=[
                    {"name": "web", "image": "nginx:1.27-alpine"},
                    {"name": "sidecar", "image": "registry.k8s.io/pause:3.9"},
                ],
            ),
        )
        expect(rd.returncode == 0, f"create dep-set failed: {rd.stderr}")

        r_img = self.run_kubectl("set", "image", "deployment/dep-set", "-n", self.ns, "web=nginx:1.28-alpine")
        expect(r_img.returncode == 0 and "image updated" in r_img.stdout, f"out={r_img.stdout!r} err={r_img.stderr!r}")

        r_env = self.run_kubectl("set", "env", "deployment/dep-set", "-n", self.ns, "-c", "web", "LOG_LEVEL=debug", "MODE=prod")
        expect(r_env.returncode == 0 and "env updated" in r_env.stdout, f"out={r_env.stdout!r} err={r_env.stderr!r}")

        r_env_list = self.run_kubectl("set", "env", "deployment/dep-set", "-n", self.ns, "-c", "web", "--list")
        expect(
            r_env_list.returncode == 0 and "LOG_LEVEL=debug" in r_env_list.stdout and "MODE=prod" in r_env_list.stdout,
            r_env_list.stdout,
        )

        r_env_rm = self.run_kubectl("set", "env", "deployment/dep-set", "-n", self.ns, "-c", "web", "LOG_LEVEL-")
        expect(r_env_rm.returncode == 0 and "env updated" in r_env_rm.stdout, f"out={r_env_rm.stdout!r} err={r_env_rm.stderr!r}")

        r_res = self.run_kubectl(
            "set",
            "resources",
            "deployment/dep-set",
            "-n",
            self.ns,
            "-c=web",
            "--limits=cpu=250m,memory=128Mi",
            "--requests=cpu=100m,memory=64Mi",
        )
        expect(r_res.returncode == 0 and "resource requirements updated" in r_res.stdout, f"out={r_res.stdout!r} err={r_res.stderr!r}")

        rg_set = self.run_kubectl("get", "deployment", "dep-set", "-n", self.ns, "-o", "json")
        expect(rg_set.returncode == 0, rg_set.stderr)
        cs = {c["name"]: c for c in json.loads(rg_set.stdout)["spec"]["template"]["spec"]["containers"]}
        expect(cs["web"]["image"] == "nginx:1.28-alpine", cs["web"])
        expect(cs["sidecar"]["image"] == "registry.k8s.io/pause:3.9", cs["sidecar"])
        expect(cs["web"].get("env") == [{"name": "MODE", "value": "prod"}], cs["web"])
        expect("env" not in cs["sidecar"], cs["sidecar"])
        expect(
            cs["web"]["resources"]
            == {
                "limits": {"cpu": "250m", "memory": "128Mi"},
                "requests": {"cpu": "100m", "memory": "64Mi"},
            },
            cs["web"]["resources"],
        )
        return "label (add/conflict/overwrite/remove/stale-RV), annotate, set (image/env/resources) OK"

    def test_07_patch_dry_run_noop_and_field_validation(self) -> str:
        rc = self.run_kubectl(
            "create",
            "-n",
            self.ns,
            "-f",
            "-",
            "-o",
            "json",
            stdin=_cm("cm-val", {"a": "1"}),
        )
        expect(rc.returncode == 0, rc.stderr)
        rv0 = json.loads(rc.stdout)["metadata"]["resourceVersion"]

        # 1. Server dry-run across merge + json patches does not persist or bump RV.
        for ptype, payload in (
            ("merge", '{"data":{"a":"dry-merge"}}'),
            ("json", '[{"op":"replace","path":"/data/a","value":"dry-json"}]'),
            ("strategic", '{"data":{"a":"dry-smp"}}'),
        ):
            r_dry = self.run_kubectl(
                "patch",
                "configmap",
                "cm-val",
                "-n",
                self.ns,
                f"--type={ptype}",
                "-p",
                payload,
                "--dry-run=server",
                "-o",
                "json",
            )
            expect(r_dry.returncode == 0, f"dry-run {ptype} failed: {r_dry.stderr}")
            expect(json.loads(r_dry.stdout)["data"]["a"] == f"dry-{ptype if ptype != 'strategic' else 'smp'}", r_dry.stdout)

        rg = self.run_kubectl("get", "configmap", "cm-val", "-n", self.ns, "-o", "json")
        expect(rg.returncode == 0, rg.stderr)
        got = json.loads(rg.stdout)
        expect(got["data"] == {"a": "1"} and got["metadata"]["resourceVersion"] == rv0, got)

        # 2. No-op patch elides storage write and prints `(no change)`.
        r_noop = self.run_kubectl(
            "patch",
            "configmap",
            "cm-val",
            "-n",
            self.ns,
            "--type=merge",
            "-p",
            '{"data":{"a":"1"}}',
        )
        expect(r_noop.returncode == 0 and "patched (no change)" in r_noop.stdout, f"out={r_noop.stdout!r} err={r_noop.stderr!r}")
        rg2 = self.run_kubectl("get", "configmap", "cm-val", "-n", self.ns, "-o", "json")
        expect(json.loads(rg2.stdout)["metadata"]["resourceVersion"] == rv0, "no-op patch unexpectedly bumped RV")

        # 3. fieldValidation on PATCH: Warn (default kubectl patch), Strict (422), Ignore (silent).
        r_warn = self.run_kubectl(
            "patch",
            "configmap",
            "cm-val",
            "-n",
            self.ns,
            "--type=merge",
            "-p",
            '{"bogusField":123}',
        )
        expect(r_warn.returncode == 0, f"default warn patch failed: {r_warn.stderr}")
        expect('Warning: unknown field "bogusField"' in r_warn.stderr, f"missing unknown field warning: {r_warn.stderr!r}")

        # Direct HTTP strict / ignore fieldValidation on PATCH via KubeClient.
        client = KubeClient(self.kubectl, self.server.kubeconfig, self.workdir, env=self._env())
        r_http_strict = client.request(
            "PATCH",
            f"/api/v1/namespaces/{self.ns}/configmaps/cm-val?fieldValidation=Strict",
            headers={"Content-Type": CT_MERGE_PATCH},
            body=b'{"bogusField":123}',
        )
        expect(
            r_http_strict.data["status"] == 422
            and "strict decoding error" in r_http_strict.data["body"]["message"].lower()
            and "bogusField" in r_http_strict.data["body"]["message"],
            f"expected 422 Invalid for fieldValidation=Strict PATCH, got: {r_http_strict.data}",
        )
        r_http_ign = client.request(
            "PATCH",
            f"/api/v1/namespaces/{self.ns}/configmaps/cm-val?fieldValidation=Ignore",
            headers={"Content-Type": CT_MERGE_PATCH},
            body=b'{"bogusField":123}',
        )
        expect(r_http_ign.data["status"] == 200 and "warning" not in r_http_ign.headers, r_http_ign.headers)
        return "dry-run (merge/json/strategic) + no-op elision + fieldValidation (Warn/Strict/Ignore) OK"

    def run_all(self) -> bool:
        tests = [
            ("json-patch-and-test-op-atomicity", self.test_01_json_patch_and_test_op_atomicity),
            ("merge-patch-nested-and-null-deletion", self.test_02_merge_patch_nested_and_null_deletion),
            ("strategic-merge-patch-deployment-and-pod", self.test_03_strategic_merge_patch_deployment_and_pod),
            ("edit-roundtrip-invalid-and-conflict-retry", self.test_04_edit_roundtrip_invalid_and_conflict_retry),
            ("subresource-status-and-scale", self.test_05_subresource_status_and_scale),
            ("label-annotate-and-set", self.test_06_label_annotate_and_set),
            ("patch-dry-run-noop-and-field-validation", self.test_07_patch_dry_run_noop_and_field_validation),
        ]
        for name, fn in tests:
            self.check(name, fn)
        return self.failed == 0


def _phase1_patch_edit_group():
    """Return a Phase-1 view of the registered `GROUPS["patch-edit"]` group and
    the exact set of expected non-CRD built-in step IDs: keeps every built-in
    (`ConfigMap`, `Deployment`) step verbatim while excluding only the 12
    `apiextensions.k8s.io/v1` CRD steps gated on Phase-2 `rk-crd`."""
    base = GROUPS["patch-edit"]
    all_steps = base.build()
    all_ids = [s.id for s in all_steps]
    seen_ids = frozenset(all_ids)
    expect(
        len(all_ids) == len(seen_ids),
        f"GROUPS['patch-edit'] has duplicate step IDs: {len(all_ids)} steps vs {len(seen_ids)} unique",
    )
    missing = PHASE2_CRD_STEP_IDS - seen_ids
    expect(not missing, f"PHASE2_CRD_STEP_IDS drifted from GROUPS['patch-edit']: missing {sorted(missing)}")
    expected_step_ids = seen_ids - PHASE2_CRD_STEP_IDS
    expect(bool(expected_step_ids), "filtered GROUPS['patch-edit'] has no built-in steps")

    def build_phase1():
        return [s for s in base.build() if s.id not in PHASE2_CRD_STEP_IDS]

    return dataclasses.replace(base, build=build_phase1, uses_crd=False), expected_step_ids


def run_registered_patch_group(
    server: HarnessServer,
    slots: list[str],
    bins: dict[str, tuple[str, Path]],
    versions: dict,
    workdir: Path,
    guard: SignalGuard,
    *,
    verbose: bool = False,
) -> tuple[int, int, list[str]]:
    """Execute the repository's registered `patch-edit` capability group from
    `tools/kubectl-skew-harness` (`--profile apiserver`) against the live
    `HarnessServer` for every selected kubectl slot."""
    group, expected_step_ids = _phase1_patch_edit_group()
    skew_work = workdir / "skew-patch-work"
    skew_out = workdir / "skew-patch-out"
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
    print(
        f"==> [test-kubectl-patch-edit] running registered skew-harness group '{group.name}' "
        f"(--profile apiserver; {len(expected_step_ids)} Phase-1 built-in steps/slot, "
        f"{len(PHASE2_CRD_STEP_IDS)} Phase-2 CRD steps deferred to rk-crd)",
        flush=True,
    )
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
        failures.append(f"skew-patch-edit: expected {len(slots)} slot results, got {len(results)}")

    seen_clients: set[str] = set()
    for row in results:
        client_id = row["client"]
        seen_clients.add(client_id)
        ver = row["version"]
        passed += int(row["pass"])
        skipped = int(row.get("skip", 0))
        transcript_path = skew_out / group.name / f"{client_id}.json"
        step_failures = 0
        passed_ids: set[str] = set()
        failed_ids: set[str] = set()
        skipped_ids: set[str] = set()
        if not transcript_path.is_file():
            step_failures += 1
            failures.append(f"{client_id} ({ver}) skew-patch-edit missing transcript: {transcript_path}")
        else:
            transcript = json.loads(transcript_path.read_text())
            if transcript.get("error"):
                step_failures += 1
                failures.append(f"{client_id} ({ver}) skew-patch-edit prepare: {transcript['error']}")
            for step in transcript.get("steps", []):
                step_id = str(step.get("id", ""))
                status = step.get("status")
                if status == "pass":
                    if step_id in passed_ids:
                        step_failures += 1
                        failures.append(f"{client_id} ({ver}) skew-patch-edit/{step_id}: duplicate passing step")
                    passed_ids.add(step_id)
                elif status == "fail":
                    failed_ids.add(step_id)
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
                    failures.append(f"{client_id} ({ver}) skew-patch-edit/{step_id}: {detail}")
                elif status == "skip":
                    skipped_ids.add(step_id)
                    step_failures += 1
                    reason = str(step.get("reason") or step.get("skip_reason") or "").strip()
                    suffix = f" ({reason})" if reason else ""
                    failures.append(f"{client_id} ({ver}) skew-patch-edit/{step_id}: unexpectedly skipped{suffix}")
                else:
                    step_failures += 1
                    failures.append(f"{client_id} ({ver}) skew-patch-edit/{step_id}: unexpected status {status!r}")
            unaccounted_missing = sorted(expected_step_ids - passed_ids - failed_ids - skipped_ids)
            if unaccounted_missing:
                step_failures += len(unaccounted_missing)
                failures.append(
                    f"{client_id} ({ver}) skew-patch-edit missing expected built-in step(s): {unaccounted_missing}"
                )
            unexpected_passed = sorted(passed_ids - expected_step_ids)
            if unexpected_passed:
                step_failures += len(unexpected_passed)
                failures.append(
                    f"{client_id} ({ver}) skew-patch-edit unexpected built-in step(s): {unexpected_passed}"
                )
        if row.get("cleanup_errors"):
            for ce in row["cleanup_errors"]:
                step_failures += 1
                failures.append(f"{client_id} ({ver}) skew-patch-edit cleanup: {ce}")
        if skipped != 0 and not skipped_ids:
            step_failures += skipped
            failures.append(f"{client_id} ({ver}) skew-patch-edit reported {skipped} skipped step(s)")
        if (
            row["status"] != "PASS"
            or skipped != 0
            or int(row["pass"]) != len(expected_step_ids)
            or passed_ids != expected_step_ids
        ):
            if step_failures == 0:
                step_failures = max(1, int(row["fail"]), skipped)
                failures.append(
                    f"{client_id} ({ver}) skew-patch-edit status={row['status']} "
                    f"(pass={row['pass']}/{len(expected_step_ids)}, fail={row['fail']}, skip={skipped})"
                )
        failed += step_failures

    expected_clients = {f"kubectl-{s}" for s in slots}
    if seen_clients != expected_clients:
        failed += 1
        failures.append(
            f"skew-patch-edit client set mismatch: expected={sorted(expected_clients)} got={sorted(seen_clients)}"
        )

    if summary["overall"] != "PASS" and failed == 0:
        failed += 1
        failures.append(f"skew-patch-edit overall status={summary['overall']}")

    return passed, failed, failures


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="RustKube Phase-1 test-kubectl-patch-edit gate")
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
            with tempfile.TemporaryDirectory(prefix="rk-kubectl-patch-edit-") as td:
                workdir = Path(td)
                with HarnessServer(Path(args.harness_bin), workdir, guard=guard) as server:
                    print(
                        f"==> [test-kubectl-patch-edit] live rk-apiserver (RBAC + admission) ready at {server.url}",
                        flush=True,
                    )
                    for slot in slots:
                        ver, kbin = bins[slot]
                        print(f"==> [test-kubectl-patch-edit] testing kubectl {slot} ({ver})", flush=True)
                        runner = Runner(server, slot, ver, kbin, workdir)
                        runner.run_all()
                        total_pass += runner.passed
                        total_fail += runner.failed
                        all_failures.extend(runner.failures)

                    skew_pass, skew_fail, skew_failures = run_registered_patch_group(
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
                f"test-kubectl-patch-edit: interrupted by {signal.Signals(exc.signum).name}; "
                "harness process group cleaned up",
                file=sys.stderr,
                flush=True,
            )
            return exc.exit_code

    elapsed = round(time.monotonic() - t0, 2)
    tested = ", ".join(f"{s}={bins[s][0]}" for s in slots)
    print(f"==> [test-kubectl-patch-edit] summary: {total_pass} passed, {total_fail} failed ({elapsed}s) [{tested}]")
    if all_failures:
        print("FAILURES:", file=sys.stderr)
        for f in all_failures:
            print("  -", f, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
