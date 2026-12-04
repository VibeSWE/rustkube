#!/usr/bin/env python3
"""Phase-1 test-gate `test-kubectl-apply-client`: live unmodified `kubectl`
(v1.36 / v1.37 / v1.38 skew matrix) client-side 3-way merge apply
(`kubectl.kubernetes.io/last-applied-configuration`), `kubectl diff` with
server dry-run (`dryRun=All`), `kubectl apply -k`, standalone pinned
`kustomize build` piped to `kubectl apply -f -`, `kubectl apply --prune`,
and validation/error-path verification against live HTTPS `rk-apiserver`.

Executes BOTH:
  1. Targeted exit-criteria E2E tests across every selected pinned `kubectl`
     slot (`1.36`, `1.37`, `1.38`), asserting server-side HTTP methods, paths,
     `dryRun=All` query parameters, exact `Content-Type` headers, and status
     codes via `/requests`.
  2. The repository's registered `GROUPS["apply-client"]` capability group
     (`--profile apiserver`) verbatim across every selected slot with 0 skips.
"""

from __future__ import annotations

import argparse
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
from urllib.parse import parse_qs, urlsplit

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
LAST_APPLIED_ANNOTATION = "kubectl.kubernetes.io/last-applied-configuration"

CT_MERGE_PATCH = "application/merge-patch+json"
CT_STRATEGIC_PATCH = "application/strategic-merge-patch+json"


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


def _deployment(
    name: str,
    *,
    replicas: int = 1,
    containers: list[dict] | None = None,
    labels: dict[str, str] | None = None,
) -> dict:
    lbls = dict(labels) if labels is not None else {"app": name}
    cs = containers or [{"name": "app", "image": "registry.k8s.io/pause:3.10.1"}]
    return {
        "apiVersion": "apps/v1",
        "kind": "Deployment",
        "metadata": {"name": name, "labels": lbls},
        "spec": {
            "replicas": replicas,
            "selector": {"matchLabels": {"app": name}},
            "template": {
                "metadata": {"labels": {"app": name}},
                "spec": {"containers": cs},
            },
        },
    }


def _has_dry_run_all(target: str) -> bool:
    qs = parse_qs(urlsplit(target).query, keep_blank_values=True)
    return "All" in qs.get("dryRun", [])


class Runner:
    """Executes targeted client-side apply, diff, kustomize, prune, and
    validation exit-criteria tests for one pinned kubectl slot."""

    def __init__(
        self,
        server: HarnessServer,
        slot: str,
        version: str,
        kubectl: Path,
        kustomize: Path,
        kustomize_version: str,
        workdir: Path,
    ) -> None:
        self.server = server
        self.slot = slot
        self.version = version
        self.kubectl = kubectl
        self.kustomize = kustomize
        self.kustomize_version = kustomize_version
        self.slug = slot.replace(".", "-")
        self.ns = f"ac-{self.slug}"
        self.workdir = workdir / f"kubectl-{slot}"
        self.workdir.mkdir(parents=True, exist_ok=True)
        self.shared_cache = self.workdir / "disco-cache"
        self.shared_cache.mkdir(parents=True, exist_ok=True)
        self.passed = 0
        self.failed = 0
        self.failures: list[str] = []

    def _env(self, extra_env: dict[str, str] | None = None) -> dict[str, str]:
        home = self.workdir / "admin-home"
        home.mkdir(parents=True, exist_ok=True)
        tmp = self.workdir / "tmp"
        tmp.mkdir(parents=True, exist_ok=True)
        env = {
            "PATH": f"{self.kubectl.parent}:{self.kustomize.parent}:{os.environ.get('PATH', '/usr/bin:/bin')}",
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

    def run_kustomize(
        self,
        *args: str,
        timeout: float = 30,
    ) -> subprocess.CompletedProcess[str]:
        cmd = [str(self.kustomize), *args]
        rc, out, err = run_in_group(cmd, None, timeout, self._env(), self.workdir)
        if rc is None:
            return subprocess.CompletedProcess(cmd, 124, out, err + f"\n<timed out after {timeout}s>")
        return subprocess.CompletedProcess(cmd, rc, out, err)

    def _expect_request(
        self,
        reqs: list[dict],
        *,
        method: str,
        path: str,
        statuses: tuple[int, ...] = (200,),
        content_type: str | None = None,
        dry_run_all: bool | None = None,
        context: str = "",
    ) -> dict:
        matches: list[dict] = []
        for q in reqs:
            if q.get("method") != method:
                continue
            target = str(q.get("target") or "")
            if urlsplit(target).path != path:
                continue
            if q.get("status") not in statuses:
                continue
            if content_type is not None and q.get("request_content_type") != content_type:
                continue
            if dry_run_all is not None:
                if q.get("dry_run") is not dry_run_all:
                    continue
                if method != "DELETE" and _has_dry_run_all(target) != dry_run_all:
                    continue
                if not dry_run_all and _has_dry_run_all(target):
                    continue
            matches.append(q)
        prefix = f"{context}: " if context else ""
        expect(
            bool(matches),
            f"{prefix}expected {method} {path} (statuses={statuses}, content_type={content_type!r}, "
            f"dry_run_all={dry_run_all!r}), got: {reqs}",
        )
        return matches[-1]

    def _write_json(self, rel: str, doc: dict) -> Path:
        p = self.workdir / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(doc, indent=2) + "\n")
        return p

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

    def test_01_client_side_3way_merge_and_last_applied(self) -> str:
        self._setup_namespace()
        cm_path = f"/api/v1/namespaces/{self.ns}/configmaps/cm-3way"
        cm_coll = f"/api/v1/namespaces/{self.ns}/configmaps"

        v1_file = self._write_json(
            "3way/cm-v1.json",
            _cm("cm-3way", {"a": "1", "b": "2", "keep": "yes"}, labels={"env": "dev", "dropme": "old"}),
        )
        v2_file = self._write_json(
            "3way/cm-v2.json",
            _cm("cm-3way", {"a": "1", "c": "3", "keep": "yes"}, labels={"env": "prod"}),
        )

        # 1. Create via client-side apply: records last-applied-configuration.
        self.server.clear_requests()
        r1 = self.run_kubectl("apply", "-n", self.ns, "-f", str(v1_file))
        expect(r1.returncode == 0, f"apply create failed: {r1.stderr}")
        expect("configmap/cm-3way created" in r1.stdout, f"unexpected create stdout: {r1.stdout!r}")
        self._expect_request(
            self.server.get_requests(),
            method="POST",
            path=cm_coll,
            statuses=(201,),
            dry_run_all=False,
            context="apply create",
        )

        rg1 = self.run_kubectl("get", "configmap", "cm-3way", "-n", self.ns, "-o", "json")
        expect(rg1.returncode == 0, rg1.stderr)
        obj1 = json.loads(rg1.stdout)
        rv1 = obj1["metadata"]["resourceVersion"]
        last_applied_raw = (obj1["metadata"].get("annotations") or {}).get(LAST_APPLIED_ANNOTATION)
        expect(bool(last_applied_raw), f"missing {LAST_APPLIED_ANNOTATION}: {obj1['metadata']}")
        last_applied = json.loads(last_applied_raw)
        expect(last_applied.get("data") == {"a": "1", "b": "2", "keep": "yes"}, last_applied)

        # 2. Idempotent re-apply: client-side 3-way diff is empty, so kubectl
        #    elides the PATCH write entirely, reports unchanged, and keeps RV.
        self.server.clear_requests()
        r_idem = self.run_kubectl("apply", "-n", self.ns, "-f", str(v1_file))
        expect(r_idem.returncode == 0, f"idempotent apply failed: {r_idem.stderr}")
        expect("configmap/cm-3way unchanged" in r_idem.stdout, f"unexpected unchanged stdout: {r_idem.stdout!r}")
        reqs_idem = self.server.get_requests()
        self._expect_request(
            reqs_idem,
            method="GET",
            path=cm_path,
            statuses=(200,),
            context="apply unchanged live fetch",
        )
        idem_writes = [q for q in reqs_idem if q.get("method") in ("POST", "PUT", "PATCH", "DELETE")]
        expect(not idem_writes, f"idempotent client-side apply unexpectedly sent writes: {idem_writes}")
        rg_idem = self.run_kubectl("get", "configmap", "cm-3way", "-n", self.ns, "-o", "json")
        expect(rg_idem.returncode == 0, rg_idem.stderr)
        expect(
            json.loads(rg_idem.stdout)["metadata"]["resourceVersion"] == rv1,
            "idempotent apply unexpectedly bumped resourceVersion",
        )

        # 3. Third-party / out-of-band patch adds a data key and label not in last-applied.
        roob = self.run_kubectl(
            "patch",
            "configmap",
            "cm-3way",
            "-n",
            self.ns,
            "--type=merge",
            "-p",
            '{"data":{"oob":"kept"},"metadata":{"labels":{"external":"stay"}}}',
        )
        expect(roob.returncode == 0, f"oob patch failed: {roob.stderr}")

        # 4. 3-way merge apply v2: removes deleted `b` and `dropme`, adds `c`,
        #    updates `env`, and preserves out-of-band `oob` and `external`.
        self.server.clear_requests()
        r2 = self.run_kubectl("apply", "-n", self.ns, "-f", str(v2_file))
        expect(r2.returncode == 0, f"3-way apply v2 failed: {r2.stderr}")
        expect("configmap/cm-3way configured" in r2.stdout, f"unexpected v2 stdout: {r2.stdout!r}")
        self._expect_request(
            self.server.get_requests(),
            method="PATCH",
            path=cm_path,
            statuses=(200,),
            content_type=CT_STRATEGIC_PATCH,
            dry_run_all=False,
            context="apply 3-way merge patch",
        )

        rg2 = self.run_kubectl("get", "configmap", "cm-3way", "-n", self.ns, "-o", "json")
        expect(rg2.returncode == 0, rg2.stderr)
        obj2 = json.loads(rg2.stdout)
        expect(
            obj2["data"] == {"a": "1", "c": "3", "keep": "yes", "oob": "kept"},
            f"3-way merge data mismatch: {obj2['data']}",
        )
        expect(
            obj2["metadata"].get("labels") == {"env": "prod", "external": "stay"},
            f"3-way merge labels mismatch: {obj2['metadata'].get('labels')}",
        )

        # 5. `view-last-applied` reflects v2 (without out-of-band fields).
        rvla = self.run_kubectl("apply", "view-last-applied", "configmap/cm-3way", "-n", self.ns, "-o", "json")
        expect(rvla.returncode == 0, f"view-last-applied failed: {rvla.stderr}")
        vla_doc = json.loads(rvla.stdout)
        expect(vla_doc.get("data") == {"a": "1", "c": "3", "keep": "yes"}, vla_doc)

        # 6. 3-way merge on a Deployment strategic list (env vars merged by name):
        #    delete one managed env var while preserving an out-of-band env var.
        dep_path = f"/apis/apps/v1/namespaces/{self.ns}/deployments/dep-3way"
        dep_v1 = self._write_json(
            "3way/dep-v1.json",
            _deployment(
                "dep-3way",
                containers=[
                    {
                        "name": "app",
                        "image": "registry.k8s.io/pause:3.10.1",
                        "env": [
                            {"name": "KEEP", "value": "1"},
                            {"name": "DROP", "value": "2"},
                        ],
                    }
                ],
            ),
        )
        dep_v2 = self._write_json(
            "3way/dep-v2.json",
            _deployment(
                "dep-3way",
                containers=[
                    {
                        "name": "app",
                        "image": "registry.k8s.io/pause:3.10.1",
                        "env": [
                            {"name": "KEEP", "value": "1"},
                            {"name": "ADDED", "value": "3"},
                        ],
                    }
                ],
            ),
        )
        expect(self.run_kubectl("apply", "-n", self.ns, "-f", str(dep_v1)).returncode == 0, "apply dep v1 failed")
        r_dep_oob = self.run_kubectl(
            "patch",
            "deployment",
            "dep-3way",
            "-n",
            self.ns,
            "--type=strategic",
            "-p",
            '{"spec":{"template":{"spec":{"containers":[{"name":"app","env":[{"name":"OOB","value":"keep"}]}]}}}}',
        )
        expect(r_dep_oob.returncode == 0, f"dep oob patch failed: {r_dep_oob.stderr}")
        self.server.clear_requests()
        r_dep_v2 = self.run_kubectl("apply", "-n", self.ns, "-f", str(dep_v2))
        expect(r_dep_v2.returncode == 0, f"apply dep v2 failed: {r_dep_v2.stderr}")
        self._expect_request(
            self.server.get_requests(),
            method="PATCH",
            path=dep_path,
            statuses=(200,),
            content_type=CT_STRATEGIC_PATCH,
            dry_run_all=False,
            context="deployment 3-way merge patch",
        )
        rg_dep = self.run_kubectl("get", "deployment", "dep-3way", "-n", self.ns, "-o", "json")
        expect(rg_dep.returncode == 0, rg_dep.stderr)
        envs = {
            e["name"]: e["value"]
            for e in json.loads(rg_dep.stdout)["spec"]["template"]["spec"]["containers"][0].get("env", [])
        }
        expect(
            envs == {"KEEP": "1", "ADDED": "3", "OOB": "keep"},
            f"deployment 3-way env merge mismatch: {envs}",
        )
        return "ConfigMap + Deployment 3-way merge deleted removed fields and preserved out-of-band fields"

    def test_02_kubectl_diff_server_dry_run_and_exit_codes(self) -> str:
        cm_path = f"/api/v1/namespaces/{self.ns}/configmaps/cm-3way"
        cm_coll = f"/api/v1/namespaces/{self.ns}/configmaps"

        v2_file = self.workdir / "3way/cm-v2.json"
        v3_file = self._write_json(
            "3way/cm-v3.json",
            _cm("cm-3way", {"a": "changed", "c": "3", "d": "4", "keep": "yes"}, labels={"env": "prod"}),
        )
        new_file = self._write_json("3way/cm-diff-new.json", _cm("cm-diff-new", {"fresh": "yes"}))
        unknown_file = self._write_json(
            "3way/unknown-kind.json",
            {"apiVersion": "v1", "kind": "NoSuchKind", "metadata": {"name": "bad-diff"}},
        )

        before = json.loads(self.run_kubectl("get", "configmap", "cm-3way", "-n", self.ns, "-o", "json").stdout)
        before_rv = before["metadata"]["resourceVersion"]
        before_data = before["data"]

        # 1. Unchanged diff: exits 0, empty stdout, and never performs a live write
        #    (kubectl elides empty client-side 3-way patches or uses dryRun=All).
        self.server.clear_requests()
        rd0 = self.run_kubectl("diff", "-n", self.ns, "-f", str(v2_file))
        expect(rd0.returncode == 0, f"diff unchanged expected rc=0, got rc={rd0.returncode}: {rd0.stderr}")
        expect(rd0.stdout.strip() == "", f"diff unchanged expected empty stdout, got: {rd0.stdout!r}")
        reqs_unchanged = self.server.get_requests()
        self._expect_request(
            reqs_unchanged,
            method="GET",
            path=cm_path,
            statuses=(200,),
            context="diff unchanged live fetch",
        )
        unchanged_non_dry_writes = [
            q
            for q in reqs_unchanged
            if q["method"] in ("POST", "PUT", "PATCH", "DELETE") and q.get("dry_run") is not True
        ]
        expect(not unchanged_non_dry_writes, f"diff unchanged issued non-dryRun write(s): {unchanged_non_dry_writes}")

        # 2. Changed diff: exits 1, prints unified diff, uses server dryRun=All, zero mutation.
        self.server.clear_requests()
        rd1 = self.run_kubectl("diff", "-n", self.ns, "-f", str(v3_file))
        expect(rd1.returncode == 1, f"diff changed expected rc=1, got rc={rd1.returncode} stderr={rd1.stderr!r}")
        expect('-  a: "1"' in rd1.stdout and "+  a: changed" in rd1.stdout, f"unexpected diff output:\n{rd1.stdout}")
        expect('+  d: "4"' in rd1.stdout, f"expected added key in diff output:\n{rd1.stdout}")
        reqs_changed = self.server.get_requests()
        self._expect_request(
            reqs_changed,
            method="PATCH",
            path=cm_path,
            statuses=(200,),
            content_type=CT_STRATEGIC_PATCH,
            dry_run_all=True,
            context="diff changed dryRun=All",
        )
        non_dry_writes = [
            q
            for q in reqs_changed
            if q["method"] in ("POST", "PUT", "PATCH", "DELETE") and q.get("dry_run") is not True
        ]
        expect(not non_dry_writes, f"kubectl diff issued non-dryRun write(s): {non_dry_writes}")

        after = json.loads(self.run_kubectl("get", "configmap", "cm-3way", "-n", self.ns, "-o", "json").stdout)
        expect(
            after["metadata"]["resourceVersion"] == before_rv and after["data"] == before_data,
            f"kubectl diff mutated live object: rv {before_rv}->{after['metadata']['resourceVersion']}, data={after['data']}",
        )

        # 3. Brand-new object diff: exits 1, uses POST dryRun=All, does not create object.
        self.server.clear_requests()
        rd_new = self.run_kubectl("diff", "-n", self.ns, "-f", str(new_file))
        expect(rd_new.returncode == 1, f"diff new expected rc=1, got rc={rd_new.returncode} stderr={rd_new.stderr!r}")
        expect("+  name: cm-diff-new" in rd_new.stdout, f"unexpected new diff stdout:\n{rd_new.stdout}")
        reqs_new = self.server.get_requests()
        self._expect_request(
            reqs_new,
            method="POST",
            path=cm_coll,
            statuses=(201, 200),
            dry_run_all=True,
            context="diff new object dryRun=All",
        )
        rg_new = self.run_kubectl("get", "configmap", "cm-diff-new", "-n", self.ns)
        expect(
            0 < rg_new.returncode < 124 and "not found" in rg_new.stderr.lower(),
            f"diff created new object: rc={rg_new.returncode} stdout={rg_new.stdout!r} stderr={rg_new.stderr!r}",
        )

        # 4. Unknown kind diff: normal kubectl error exit (>1, not timeout 124 or signal) with diagnostic.
        rd_err = self.run_kubectl("diff", "-n", self.ns, "-f", str(unknown_file))
        expect(
            1 < rd_err.returncode < 124,
            f"diff error expected normal error exit (1 < rc < 124), got rc={rd_err.returncode} stderr={rd_err.stderr!r}",
        )
        expect(
            'no matches for kind "NoSuchKind"' in rd_err.stderr
            or "NoSuchKind" in rd_err.stderr,
            f"unexpected diff unknown-kind stderr: {rd_err.stderr!r}",
        )
        return "unchanged=0, changed=1, new=1, error>1; verified wire dryRun=All and zero mutation"

    def test_03_kustomize_apply_k_and_standalone_pipe(self) -> str:
        kdir = self.workdir / "kust"
        kdir.mkdir(parents=True, exist_ok=True)
        kustomization_yaml = """apiVersion: kustomize.config.k8s.io/v1beta1
kind: Kustomization
namePrefix: ka-
labels:
- pairs:
    app: kust-gate
  includeSelectors: false
resources:
- base.json
configMapGenerator:
- name: gen
  literals:
  - color=blue
  - tier=frontend
"""
        (kdir / "kustomization.yaml").write_text(kustomization_yaml)
        base_path = kdir / "base.json"
        base_path.write_text(json.dumps(_cm("base", {"from": "kustomize-v1"}), indent=2) + "\n")

        # 1. Built-in `kubectl apply -k <dir>`.
        rk = self.run_kubectl("apply", "-n", self.ns, "-k", str(kdir))
        expect(rk.returncode == 0, f"kubectl apply -k failed: {rk.stderr}")
        expect("configmap/ka-base created" in rk.stdout and "configmap/ka-gen-" in rk.stdout, rk.stdout)

        rlist = self.run_kubectl("get", "configmaps", "-n", self.ns, "-l", "app=kust-gate", "-o", "json")
        expect(rlist.returncode == 0, rlist.stderr)
        items = json.loads(rlist.stdout)["items"]
        names = sorted(i["metadata"]["name"] for i in items)
        expect(
            len(names) == 2 and names[0] == "ka-base" and names[1].startswith("ka-gen-"),
            f"unexpected kustomize resources: {names}",
        )
        gen_name = names[1]
        by_name = {i["metadata"]["name"]: i for i in items}
        expect(by_name["ka-base"]["data"] == {"from": "kustomize-v1"}, by_name["ka-base"])
        expect(by_name[gen_name]["data"] == {"color": "blue", "tier": "frontend"}, by_name[gen_name])

        # 2. Standalone pinned `kustomize build <dir> | kubectl apply -f -` (idempotent).
        rkb = self.run_kustomize("build", str(kdir))
        expect(rkb.returncode == 0, f"standalone kustomize build failed: {rkb.stderr}")
        expect("name: ka-base" in rkb.stdout and f"name: {gen_name}" in rkb.stdout, rkb.stdout)

        rsa_idem = self.run_kubectl("apply", "-n", self.ns, "-f", "-", stdin=rkb.stdout)
        expect(rsa_idem.returncode == 0, f"standalone kustomize pipe apply failed: {rsa_idem.stderr}")
        expect(
            "configmap/ka-base unchanged" in rsa_idem.stdout and f"configmap/{gen_name} unchanged" in rsa_idem.stdout,
            rsa_idem.stdout,
        )

        # 3. Update base.json -> standalone `kustomize build` piped to `kubectl apply -f -` configures live object.
        base_path.write_text(json.dumps(_cm("base", {"from": "standalone-v2"}), indent=2) + "\n")
        rkb2 = self.run_kustomize("build", str(kdir))
        expect(rkb2.returncode == 0, f"standalone kustomize build v2 failed: {rkb2.stderr}")
        self.server.clear_requests()
        rsa2 = self.run_kubectl("apply", "-n", self.ns, "-f", "-", stdin=rkb2.stdout)
        expect(rsa2.returncode == 0, f"standalone kustomize pipe apply v2 failed: {rsa2.stderr}")
        expect("configmap/ka-base configured" in rsa2.stdout, rsa2.stdout)
        self._expect_request(
            self.server.get_requests(),
            method="PATCH",
            path=f"/api/v1/namespaces/{self.ns}/configmaps/ka-base",
            statuses=(200,),
            content_type=CT_STRATEGIC_PATCH,
            dry_run_all=False,
            context="standalone kustomize apply patch",
        )
        rg_base = json.loads(self.run_kubectl("get", "configmap", "ka-base", "-n", self.ns, "-o", "json").stdout)
        expect(rg_base["data"] == {"from": "standalone-v2"}, rg_base)

        # 4. Clean up via `kubectl delete -k`.
        rdel = self.run_kubectl("delete", "-n", self.ns, "-k", str(kdir))
        expect(rdel.returncode == 0, f"kubectl delete -k failed: {rdel.stderr}")
        expect('configmap "ka-base" deleted' in rdel.stdout, rdel.stdout)
        rlist_after = json.loads(
            self.run_kubectl("get", "configmaps", "-n", self.ns, "-l", "app=kust-gate", "-o", "json").stdout
        )
        expect(rlist_after["items"] == [], f"expected empty list after delete -k, got: {rlist_after['items']}")
        return f"apply -k + standalone kustomize ({self.kustomize_version}) build | apply -f - + delete -k OK"

    def _cm_snapshot(self, name: str) -> tuple[str, str, dict | None, dict | None]:
        rg = self.run_kubectl("get", "configmap", name, "-n", self.ns, "-o", "json")
        expect(rg.returncode == 0, f"get configmap {name} failed: {rg.stderr}")
        obj = json.loads(rg.stdout)
        meta = obj.get("metadata") or {}
        uid = str(meta.get("uid") or "")
        rv = str(meta.get("resourceVersion") or "")
        expect(bool(uid) and bool(rv), f"configmap {name} missing uid/resourceVersion: {meta}")
        return uid, rv, obj.get("data"), meta.get("labels")

    def test_04_apply_prune_and_exclusion_safety(self) -> str:
        # Unrelated objects that MUST survive pruning completely untouched.
        expect(
            self.run_kubectl(
                "apply",
                "-n",
                self.ns,
                "-f",
                "-",
                stdin=_cm("cm-other-label", {"keep": "other"}, labels={"prune-set": "other"}),
            ).returncode
            == 0,
            "create cm-other-label failed",
        )
        expect(
            self.run_kubectl(
                "apply",
                "-n",
                self.ns,
                "-f",
                "-",
                stdin=_cm("cm-unlabeled", {"keep": "none"}),
            ).returncode
            == 0,
            "create cm-unlabeled failed",
        )

        pdir = self.workdir / "prune"
        pdir.mkdir(parents=True, exist_ok=True)
        self._write_json("prune/p1.json", _cm("cm-p1", {"v": "1"}, labels={"prune-set": "target"}))
        p2 = self._write_json("prune/p2.json", _cm("cm-p2", {"v": "1"}, labels={"prune-set": "target"}))
        p3 = self._write_json("prune/p3.json", _cm("cm-p3", {"v": "1"}, labels={"prune-set": "target"}))
        p4 = self._write_json("prune/p4.json", _cm("cm-p4", {"v": "1"}, labels={"prune-set": "target"}))

        # 1. Apply {cm-p1, cm-p2, cm-p3, cm-p4}.
        r1 = self.run_kubectl(
            "apply",
            "-n",
            self.ns,
            "-f",
            str(pdir),
            "--prune",
            "-l",
            "prune-set=target",
            "--prune-allowlist=core/v1/ConfigMap",
        )
        expect(r1.returncode == 0, f"prune initial apply failed: {r1.stderr}")
        expect(
            "configmap/cm-p1 created" in r1.stdout
            and "configmap/cm-p2 created" in r1.stdout
            and "configmap/cm-p3 created" in r1.stdout
            and "configmap/cm-p4 created" in r1.stdout,
            r1.stdout,
        )

        # Capture (uid, resourceVersion, data, labels) BEFORE any pruning.
        tracked = ("cm-other-label", "cm-unlabeled", "cm-p1", "cm-p2", "cm-p3", "cm-p4")
        before_snaps = {name: self._cm_snapshot(name) for name in tracked}

        # 2. Remove p3 and run --prune with --dry-run=server: kubectl sends
        #    DELETE with `DeleteOptions{dryRun:["All"]}` in the body (or
        #    `?dryRun=All`), verified via server-parsed `dry_run=True`, and
        #    rk-apiserver must NOT delete or mutate any object.
        p3.unlink()
        self.server.clear_requests()
        r_dry = self.run_kubectl(
            "apply",
            "-n",
            self.ns,
            "-f",
            str(pdir),
            "--prune",
            "--dry-run=server",
            "-l",
            "prune-set=target",
            "--prune-allowlist=core/v1/ConfigMap",
        )
        expect(r_dry.returncode == 0, f"prune dry-run=server failed: {r_dry.stderr}")
        expect("configmap/cm-p3 pruned" in r_dry.stdout, r_dry.stdout)
        del_req = self._expect_request(
            self.server.get_requests(),
            method="DELETE",
            path=f"/api/v1/namespaces/{self.ns}/configmaps/cm-p3",
            statuses=(200,),
            dry_run_all=True,
            context="prune dry-run DELETE",
        )
        expect(
            del_req.get("dry_run") is True,
            f"expected server-parsed dry_run=True (query dryRun=All or DeleteOptions.dryRun=['All']), got: {del_req}",
        )
        for name in tracked:
            after_dry = self._cm_snapshot(name)
            expect(
                after_dry == before_snaps[name],
                f"prune --dry-run=server mutated {name}: before={before_snaps[name]} after={after_dry}",
            )

        # 3. Also remove p2 and update p4 (keeping p1 untouched), then run live
        #    --prune: deletes cm-p2 and cm-p3, configures cm-p4 in place, and
        #    leaves cm-p1, cm-other-label, and cm-unlabeled byte-for-byte intact.
        p2.unlink()
        p4.write_text(json.dumps(_cm("cm-p4", {"v": "2"}, labels={"prune-set": "target"}), indent=2) + "\n")
        self.server.clear_requests()
        r2 = self.run_kubectl(
            "apply",
            "-n",
            self.ns,
            "-f",
            str(pdir),
            "--prune",
            "-l",
            "prune-set=target",
            "--prune-allowlist=core/v1/ConfigMap",
        )
        expect(r2.returncode == 0, f"prune apply failed: {r2.stderr}")
        expect(
            "configmap/cm-p1 unchanged" in r2.stdout
            and "configmap/cm-p4 configured" in r2.stdout
            and "configmap/cm-p2 pruned" in r2.stdout
            and "configmap/cm-p3 pruned" in r2.stdout,
            r2.stdout,
        )
        reqs_prune = self.server.get_requests()
        self._expect_request(
            reqs_prune,
            method="PATCH",
            path=f"/api/v1/namespaces/{self.ns}/configmaps/cm-p4",
            statuses=(200,),
            content_type=CT_STRATEGIC_PATCH,
            dry_run_all=False,
            context="prune update cm-p4",
        )
        self._expect_request(
            reqs_prune,
            method="DELETE",
            path=f"/api/v1/namespaces/{self.ns}/configmaps/cm-p2",
            statuses=(200,),
            dry_run_all=False,
            context="prune delete cm-p2",
        )
        self._expect_request(
            reqs_prune,
            method="DELETE",
            path=f"/api/v1/namespaces/{self.ns}/configmaps/cm-p3",
            statuses=(200,),
            dry_run_all=False,
            context="prune delete cm-p3",
        )

        r_target = self.run_kubectl("get", "configmaps", "-n", self.ns, "-l", "prune-set=target", "-o", "name")
        expect(r_target.returncode == 0, r_target.stderr)
        expect(
            sorted(r_target.stdout.strip().splitlines()) == ["configmap/cm-p1", "configmap/cm-p4"],
            f"unexpected target set: {r_target.stdout!r}",
        )
        p4_uid, p4_rv, p4_data, p4_labels = self._cm_snapshot("cm-p4")
        expect(
            p4_uid == before_snaps["cm-p4"][0]
            and p4_rv != before_snaps["cm-p4"][1]
            and p4_data == {"v": "2"}
            and p4_labels == before_snaps["cm-p4"][3],
            f"cm-p4 unexpected state after prune update: before={before_snaps['cm-p4']} after={(p4_uid, p4_rv, p4_data, p4_labels)}",
        )

        # Retained unchanged target + unrelated resources keep identical (uid, RV, data, labels).
        for survivor in ("cm-p1", "cm-other-label", "cm-unlabeled"):
            after_live = self._cm_snapshot(survivor)
            expect(
                after_live == before_snaps[survivor],
                f"prune mutated surviving resource {survivor}: before={before_snaps[survivor]} after={after_live}",
            )
        return "pruned removed resources (real + dry-run=server) while preserving exact (uid, RV, data, labels) of retained & unrelated objects"

    def test_05_validation_dry_run_and_error_paths(self) -> str:
        cm_path = f"/api/v1/namespaces/{self.ns}/configmaps/cm-3way"
        cm_coll = f"/api/v1/namespaces/{self.ns}/configmaps"
        v3_file = self.workdir / "3way/cm-v3.json"
        new_file = self.workdir / "3way/cm-diff-new.json"
        bad_file = self._write_json("3way/bad-strict.json", {**_cm("cm-bad-strict"), "bogus": True})
        unknown_file = self.workdir / "3way/unknown-kind.json"

        before = json.loads(self.run_kubectl("get", "configmap", "cm-3way", "-n", self.ns, "-o", "json").stdout)
        before_rv = before["metadata"]["resourceVersion"]

        # 1. `kubectl apply --dry-run=server` on existing object: wire PATCH dryRun=All, no persistence.
        self.server.clear_requests()
        rdr = self.run_kubectl("apply", "-n", self.ns, "-f", str(v3_file), "--dry-run=server", "-o", "json")
        expect(rdr.returncode == 0, f"apply --dry-run=server failed: {rdr.stderr}")
        preview = json.loads(rdr.stdout)
        expect(preview["data"]["a"] == "changed" and preview["data"]["d"] == "4", preview)
        self._expect_request(
            self.server.get_requests(),
            method="PATCH",
            path=cm_path,
            statuses=(200,),
            content_type=CT_STRATEGIC_PATCH,
            dry_run_all=True,
            context="apply --dry-run=server existing",
        )
        after = json.loads(self.run_kubectl("get", "configmap", "cm-3way", "-n", self.ns, "-o", "json").stdout)
        expect(
            after["metadata"]["resourceVersion"] == before_rv and after["data"]["a"] == "1",
            f"apply --dry-run=server mutated live object: {after}",
        )

        # 2. `kubectl apply --dry-run=server` on new object: wire POST dryRun=All, not persisted.
        self.server.clear_requests()
        rdr_new = self.run_kubectl("apply", "-n", self.ns, "-f", str(new_file), "--dry-run=server", "-o", "json")
        expect(rdr_new.returncode == 0, f"apply --dry-run=server new failed: {rdr_new.stderr}")
        expect(json.loads(rdr_new.stdout)["metadata"]["name"] == "cm-diff-new", rdr_new.stdout)
        self._expect_request(
            self.server.get_requests(),
            method="POST",
            path=cm_coll,
            statuses=(201, 200),
            dry_run_all=True,
            context="apply --dry-run=server new",
        )
        expect(
            self.run_kubectl("get", "configmap", "cm-diff-new", "-n", self.ns).returncode != 0,
            "apply --dry-run=server created cm-diff-new",
        )

        # 3. `--validate=strict` rejects unknown field.
        r_bad = self.run_kubectl("apply", "-n", self.ns, "--validate=strict", "-f", str(bad_file))
        expect(
            0 < r_bad.returncode < 124,
            f"strict validation expected normal error exit, got rc={r_bad.returncode} stdout={r_bad.stdout!r} stderr={r_bad.stderr!r}",
        )
        expect('unknown field "bogus"' in r_bad.stderr, f"unexpected strict validation stderr: {r_bad.stderr!r}")
        r_get_bad = self.run_kubectl("get", "configmap", "cm-bad-strict", "-n", self.ns)
        expect(
            0 < r_get_bad.returncode < 124 and "not found" in r_get_bad.stderr.lower(),
            f"cm-bad-strict should not exist after strict validation error: rc={r_get_bad.returncode} stderr={r_get_bad.stderr!r}",
        )

        # 4. Unknown kind fails cleanly (both default validation and --validate=false).
        r_unk = self.run_kubectl("apply", "-n", self.ns, "-f", str(unknown_file))
        expect(
            0 < r_unk.returncode < 124,
            f"unknown kind expected normal error exit, got rc={r_unk.returncode} stdout={r_unk.stdout!r} stderr={r_unk.stderr!r}",
        )
        expect(
            "NoSuchKind" in r_unk.stderr
            or "no matches for kind" in r_unk.stderr
            or "error validating" in r_unk.stderr,
            f"unexpected unknown-kind stderr: {r_unk.stderr!r}",
        )
        r_unk_noval = self.run_kubectl("apply", "-n", self.ns, "--validate=false", "-f", str(unknown_file))
        expect(
            0 < r_unk_noval.returncode < 124,
            f"unknown kind (--validate=false) expected normal error exit, got rc={r_unk_noval.returncode} stdout={r_unk_noval.stdout!r} stderr={r_unk_noval.stderr!r}",
        )
        expect(
            'no matches for kind "NoSuchKind"' in r_unk_noval.stderr,
            f"unexpected unknown-kind (--validate=false) stderr: {r_unk_noval.stderr!r}",
        )

        # 5. `set-last-applied` updates the annotation without mutating live data.
        r_sla = self.run_kubectl("apply", "set-last-applied", "-n", self.ns, "-f", str(v3_file))
        expect(r_sla.returncode == 0, f"set-last-applied failed: {r_sla.stderr}")
        rvla = json.loads(
            self.run_kubectl("apply", "view-last-applied", "configmap/cm-3way", "-n", self.ns, "-o", "json").stdout
        )
        expect(rvla["data"]["a"] == "changed", rvla)
        live_after_sla = json.loads(self.run_kubectl("get", "configmap", "cm-3way", "-n", self.ns, "-o", "json").stdout)
        expect(live_after_sla["data"]["a"] == "1", f"set-last-applied mutated live data: {live_after_sla['data']}")
        return "dry-run=server (existing+new) + --validate=strict + unknown kind + set-last-applied OK"

    def run_all(self) -> bool:
        tests = [
            ("client-side-3way-merge-and-last-applied", self.test_01_client_side_3way_merge_and_last_applied),
            ("kubectl-diff-server-dry-run-and-exit-codes", self.test_02_kubectl_diff_server_dry_run_and_exit_codes),
            ("kustomize-apply-k-and-standalone-pipe", self.test_03_kustomize_apply_k_and_standalone_pipe),
            ("apply-prune-and-exclusion-safety", self.test_04_apply_prune_and_exclusion_safety),
            ("validation-dry-run-and-error-paths", self.test_05_validation_dry_run_and_error_paths),
        ]
        for name, fn in tests:
            self.check(name, fn)
        return self.failed == 0


def _expected_apply_client_step_ids() -> frozenset[str]:
    group = GROUPS["apply-client"]
    all_steps = group.build()
    all_ids = [s.id for s in all_steps]
    seen_ids = frozenset(all_ids)
    expect(
        len(all_ids) == len(seen_ids),
        f"GROUPS['apply-client'] has duplicate step IDs: {len(all_ids)} steps vs {len(seen_ids)} unique",
    )
    expect(bool(seen_ids), "GROUPS['apply-client'] has no steps")
    return seen_ids


def run_registered_apply_client_group(
    server: HarnessServer,
    slots: list[str],
    bins: dict[str, tuple[str, Path]],
    kustomize_bin: Path,
    versions: dict,
    workdir: Path,
    guard: SignalGuard,
    *,
    verbose: bool = False,
) -> tuple[int, int, list[str]]:
    """Execute the repository's registered `apply-client` capability group from
    `tools/kubectl-skew-harness` (`--profile apiserver`) verbatim against the
    live `HarnessServer` for every selected kubectl slot."""
    group = GROUPS["apply-client"]
    expected_step_ids = _expected_apply_client_step_ids()
    skew_work = workdir / "skew-apply-client-work"
    skew_out = workdir / "skew-apply-client-out"
    skew_work.mkdir(parents=True, exist_ok=True)
    skew_out.mkdir(parents=True, exist_ok=True)

    aux_kubectl = bins[slots[0]][1]
    skew_bins = {f"kubectl@{s}": bins[s][1] for s in slots}
    skew_bins["kustomize@5"] = kustomize_bin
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
        f"==> [test-kubectl-apply-client] running registered skew-harness group '{group.name}' "
        f"(--profile apiserver; {len(expected_step_ids)} steps/slot, 0 deferred)",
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
        failures.append(f"skew-apply-client: expected {len(slots)} slot results, got {len(results)}")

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
            failures.append(f"{client_id} ({ver}) skew-apply-client missing transcript: {transcript_path}")
        else:
            transcript = json.loads(transcript_path.read_text())
            if transcript.get("error"):
                step_failures += 1
                failures.append(f"{client_id} ({ver}) skew-apply-client prepare: {transcript['error']}")
            for step in transcript.get("steps", []):
                step_id = str(step.get("id", ""))
                status = step.get("status")
                if status == "pass":
                    if step_id in passed_ids:
                        step_failures += 1
                        failures.append(f"{client_id} ({ver}) skew-apply-client/{step_id}: duplicate passing step")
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
                    failures.append(f"{client_id} ({ver}) skew-apply-client/{step_id}: {detail}")
                elif status == "skip":
                    skipped_ids.add(step_id)
                    step_failures += 1
                    reason = str(step.get("reason") or step.get("skip_reason") or "").strip()
                    suffix = f" ({reason})" if reason else ""
                    failures.append(f"{client_id} ({ver}) skew-apply-client/{step_id}: unexpectedly skipped{suffix}")
                else:
                    step_failures += 1
                    failures.append(f"{client_id} ({ver}) skew-apply-client/{step_id}: unexpected status {status!r}")
            unaccounted_missing = sorted(expected_step_ids - passed_ids - failed_ids - skipped_ids)
            if unaccounted_missing:
                step_failures += len(unaccounted_missing)
                failures.append(
                    f"{client_id} ({ver}) skew-apply-client missing expected step(s): {unaccounted_missing}"
                )
            unexpected_passed = sorted(passed_ids - expected_step_ids)
            if unexpected_passed:
                step_failures += len(unexpected_passed)
                failures.append(
                    f"{client_id} ({ver}) skew-apply-client unexpected step(s): {unexpected_passed}"
                )
        if row.get("cleanup_errors"):
            for ce in row["cleanup_errors"]:
                step_failures += 1
                failures.append(f"{client_id} ({ver}) skew-apply-client cleanup: {ce}")
        if skipped != 0 and not skipped_ids:
            step_failures += skipped
            failures.append(f"{client_id} ({ver}) skew-apply-client reported {skipped} skipped step(s)")
        if (
            row["status"] != "PASS"
            or skipped != 0
            or int(row["pass"]) != len(expected_step_ids)
            or passed_ids != expected_step_ids
        ):
            if step_failures == 0:
                step_failures = max(1, int(row["fail"]), skipped)
                failures.append(
                    f"{client_id} ({ver}) skew-apply-client status={row['status']} "
                    f"(pass={row['pass']}/{len(expected_step_ids)}, fail={row['fail']}, skip={skipped})"
                )
        failed += step_failures

    expected_clients = {f"kubectl-{s}" for s in slots}
    if seen_clients != expected_clients:
        failed += 1
        failures.append(
            f"skew-apply-client client set mismatch: expected={sorted(expected_clients)} got={sorted(seen_clients)}"
        )

    if summary["overall"] != "PASS" and failed == 0:
        failed += 1
        failures.append(f"skew-apply-client overall status={summary['overall']}")

    return passed, failed, failures


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="RustKube Phase-1 test-kubectl-apply-client gate")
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
    kustomize_version = versions["kustomize"]["5"]["version"]
    kustomize_bin = skew_install.resolve(cache, "kustomize", "5")

    total_pass = 0
    total_fail = 0
    all_failures: list[str] = []
    t0 = time.monotonic()

    with SignalGuard() as guard:
        try:
            with tempfile.TemporaryDirectory(prefix="rk-kubectl-apply-client-") as td:
                workdir = Path(td)
                with HarnessServer(Path(args.harness_bin), workdir, guard=guard) as server:
                    print(
                        f"==> [test-kubectl-apply-client] live rk-apiserver (RBAC + admission) ready at {server.url}",
                        flush=True,
                    )
                    for slot in slots:
                        ver, kbin = bins[slot]
                        print(
                            f"==> [test-kubectl-apply-client] testing kubectl {slot} ({ver}) + kustomize {kustomize_version}",
                            flush=True,
                        )
                        runner = Runner(server, slot, ver, kbin, kustomize_bin, kustomize_version, workdir)
                        runner.run_all()
                        total_pass += runner.passed
                        total_fail += runner.failed
                        all_failures.extend(runner.failures)

                    skew_pass, skew_fail, skew_failures = run_registered_apply_client_group(
                        server,
                        slots,
                        bins,
                        kustomize_bin,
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
                f"test-kubectl-apply-client: interrupted by {signal.Signals(exc.signum).name}; "
                "harness process group cleaned up",
                file=sys.stderr,
                flush=True,
            )
            return exc.exit_code

    elapsed = round(time.monotonic() - t0, 2)
    tested = ", ".join(f"{s}={bins[s][0]}" for s in slots)
    print(
        f"==> [test-kubectl-apply-client] summary: {total_pass} passed, {total_fail} failed ({elapsed}s) "
        f"[{tested}; kustomize={kustomize_version}]"
    )
    if all_failures:
        print("FAILURES:", file=sys.stderr)
        for f in all_failures:
            print("  -", f, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
