#!/usr/bin/env python3
"""Phase-1 test-gate `test-kubectl-apply-ssa`: live unmodified `kubectl`
(v1.36 / v1.37 / v1.38 skew matrix) Server-Side Apply (`kubectl apply --server-side`),
field ownership (`metadata.managedFields`), multi-manager conflicts (`409 Conflict`)
and `--force-conflicts`, client-side to server-side migration (ConfigMap + Deployment
strategic list-map keys), `kubectl diff --server-side` with server dry-run (`dryRun=All`),
`--dry-run=server`, and `--validate=strict` against live HTTPS `rk-apiserver`.

Executes BOTH:
  1. Targeted exit-criteria E2E tests across every selected pinned `kubectl`
     slot (`1.36`, `1.37`, `1.38`), asserting server-side HTTP methods, paths,
     `dryRun=All` / `fieldManager` / `force` query parameters, exact
     `Content-Type == "application/apply-patch+yaml"` headers, and status codes
     via `/requests`.
  2. The repository's registered `GROUPS["apply-ssa"]` capability group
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

CT_APPLY_YAML = "application/apply-patch+yaml"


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
    replicas: int | None = 1,
    containers: list[dict] | None = None,
    labels: dict[str, str] | None = None,
    include_selector: bool = True,
) -> dict:
    lbls = dict(labels) if labels is not None else {"app": name}
    cs = containers or [{"name": "app", "image": "registry.k8s.io/pause:3.10.1"}]
    spec: dict = {
        "template": {
            "metadata": {"labels": {"app": name}},
            "spec": {"containers": cs},
        },
    }
    if replicas is not None:
        spec["replicas"] = replicas
    if include_selector:
        spec["selector"] = {"matchLabels": {"app": name}}
    return {
        "apiVersion": "apps/v1",
        "kind": "Deployment",
        "metadata": {"name": name, "labels": lbls},
        "spec": spec,
    }


def _query(target: str) -> dict[str, list[str]]:
    return parse_qs(urlsplit(target).query, keep_blank_values=True)


def _has_dry_run_all(target: str) -> bool:
    return "All" in _query(target).get("dryRun", [])


def _owns_data(mfs: list[dict], manager: str, key: str, *, operation: str = "Apply") -> bool:
    for entry in mfs:
        if entry.get("manager") == manager and entry.get("operation") == operation:
            fields_data = (entry.get("fieldsV1") or {}).get("f:data") or {}
            if f"f:{key}" in fields_data:
                return True
    return False


def _owns_label(mfs: list[dict], manager: str, key: str, *, operation: str = "Apply") -> bool:
    for entry in mfs:
        if entry.get("manager") == manager and entry.get("operation") == operation:
            fields_labels = ((entry.get("fieldsV1") or {}).get("f:metadata") or {}).get("f:labels") or {}
            if f"f:{key}" in fields_labels:
                return True
    return False


def _owns_container(mfs: list[dict], manager: str, container_name: str, *, operation: str = "Apply") -> bool:
    key = f'k:{{"name":"{container_name}"}}'
    for entry in mfs:
        if entry.get("manager") == manager and entry.get("operation") == operation:
            containers = (
                (((entry.get("fieldsV1") or {}).get("f:spec") or {}).get("f:template") or {})
                .get("f:spec", {})
                .get("f:containers")
                or {}
            )
            if key in containers:
                return True
    return False


class Runner:
    """Executes targeted Server-Side Apply, conflict, migration, diff, and
    validation exit-criteria tests for one pinned kubectl slot."""

    def __init__(
        self,
        server: HarnessServer,
        slot: str,
        version: str,
        kubectl: Path,
        workdir: Path,
    ) -> None:
        self.server = server
        self.slot = slot
        self.version = version
        self.kubectl = kubectl
        self.slug = slot.replace(".", "-")
        self.ns = f"ssa-{self.slug}"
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

    def _expect_request(
        self,
        reqs: list[dict],
        *,
        method: str,
        path: str,
        statuses: tuple[int, ...] = (200,),
        content_type: str | None = None,
        dry_run_all: bool | None = None,
        field_manager: str | None = None,
        force: bool | None = None,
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
            qs = _query(target)
            if dry_run_all is not None:
                if q.get("dry_run") is not dry_run_all:
                    continue
                if method != "DELETE" and _has_dry_run_all(target) != dry_run_all:
                    continue
                if not dry_run_all and _has_dry_run_all(target):
                    continue
            if field_manager is not None and qs.get("fieldManager") != [field_manager]:
                continue
            if force is not None:
                got_force = qs.get("force") == ["true"]
                if got_force != force:
                    continue
            matches.append(q)
        prefix = f"{context}: " if context else ""
        expect(
            bool(matches),
            f"{prefix}expected {method} {path} (statuses={statuses}, content_type={content_type!r}, "
            f"dry_run_all={dry_run_all!r}, field_manager={field_manager!r}, force={force!r}), got: {reqs}",
        )
        return matches[-1]

    def _expect_no_live_writes(self, reqs: list[dict], context: str) -> None:
        non_dry_writes = [
            q
            for q in reqs
            if q.get("method") in ("POST", "PUT", "PATCH", "DELETE") and q.get("dry_run") is not True
        ]
        expect(not non_dry_writes, f"{context}: issued non-dryRun write(s): {non_dry_writes}")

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

    def _get_cm(self, name: str, *, show_managed_fields: bool = False) -> dict:
        args = ["get", "configmap", name, "-n", self.ns, "-o", "json"]
        if show_managed_fields:
            args.append("--show-managed-fields")
        rg = self.run_kubectl(*args)
        expect(rg.returncode == 0, f"get configmap {name} failed: {rg.stderr}")
        return json.loads(rg.stdout)

    def _cm_snapshot(self, name: str) -> tuple[str, str, dict | None, dict | None, list[dict]]:
        obj = self._get_cm(name, show_managed_fields=True)
        meta = obj.get("metadata") or {}
        uid = str(meta.get("uid") or "")
        rv = str(meta.get("resourceVersion") or "")
        expect(bool(uid) and bool(rv), f"configmap {name} missing uid/resourceVersion: {meta}")
        return uid, rv, obj.get("data"), meta.get("labels"), meta.get("managedFields") or []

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

    def test_01_ssa_create_managed_fields_ownership_and_idempotency(self) -> str:
        self._setup_namespace()
        cm_path = f"/api/v1/namespaces/{self.ns}/configmaps/cm-ssa"

        v1_file = self._write_json("ssa/cm-v1.json", _cm("cm-ssa", {"a": "1", "b": "2"}))
        b_only_file = self._write_json("ssa/cm-b-only.json", _cm("cm-ssa", {"b": "2"}))
        a_only_file = self._write_json("ssa/cm-a-only.json", _cm("cm-ssa", {"a": "1"}))
        empty_file = self._write_json("ssa/cm-empty.json", _cm("cm-ssa", {}))

        # 1. Create via SSA: PATCH with exact application/apply-patch+yaml, no last-applied-configuration.
        self.server.clear_requests()
        r1 = self.run_kubectl("apply", "--server-side", "-n", self.ns, "-f", str(v1_file))
        expect(r1.returncode == 0, f"ssa create failed: {r1.stderr}")
        expect("configmap/cm-ssa serverside-applied" in r1.stdout, f"unexpected stdout: {r1.stdout!r}")
        self._expect_request(
            self.server.get_requests(),
            method="PATCH",
            path=cm_path,
            statuses=(200, 201),
            content_type=CT_APPLY_YAML,
            dry_run_all=False,
            field_manager="kubectl",
            context="ssa create",
        )

        # 2. managedFields visible with --show-managed-fields and hidden by default.
        obj_mf = self._get_cm("cm-ssa", show_managed_fields=True)
        meta_mf = obj_mf["metadata"]
        rv1 = meta_mf["resourceVersion"]
        mfs = meta_mf.get("managedFields") or []
        expect(len(mfs) == 1, f"expected 1 managedFields entry, got: {mfs}")
        expect(
            mfs[0].get("manager") == "kubectl"
            and mfs[0].get("operation") == "Apply"
            and mfs[0].get("fieldsType") == "FieldsV1",
            f"unexpected managedFields[0]: {mfs[0]}",
        )
        expect(_owns_data(mfs, "kubectl", "a") and _owns_data(mfs, "kubectl", "b"), f"missing data ownership: {mfs}")
        annotations = meta_mf.get("annotations") or {}
        expect(
            LAST_APPLIED_ANNOTATION not in annotations,
            f"SSA create must not write {LAST_APPLIED_ANNOTATION}: {annotations}",
        )

        obj_hidden = self._get_cm("cm-ssa", show_managed_fields=False)
        expect("managedFields" not in obj_hidden["metadata"], f"managedFields leaked in default get: {obj_hidden}")
        ryaml_hidden = self.run_kubectl("get", "configmap", "cm-ssa", "-n", self.ns, "-o", "yaml")
        expect(ryaml_hidden.returncode == 0 and "managedFields" not in ryaml_hidden.stdout, ryaml_hidden.stdout)
        ryaml_shown = self.run_kubectl(
            "get", "configmap", "cm-ssa", "-n", self.ns, "-o", "yaml", "--show-managed-fields"
        )
        expect(
            ryaml_shown.returncode == 0
            and "managedFields:" in ryaml_shown.stdout
            and "manager: kubectl" in ryaml_shown.stdout
            and "operation: Apply" in ryaml_shown.stdout,
            ryaml_shown.stdout,
        )

        # 3. Idempotent re-apply: succeeds and MUST NOT bump resourceVersion.
        self.server.clear_requests()
        r_idem = self.run_kubectl("apply", "--server-side", "-n", self.ns, "-f", str(v1_file))
        expect(r_idem.returncode == 0, f"ssa idempotent reapply failed: {r_idem.stderr}")
        expect("configmap/cm-ssa serverside-applied" in r_idem.stdout, r_idem.stdout)
        self._expect_request(
            self.server.get_requests(),
            method="PATCH",
            path=cm_path,
            statuses=(200,),
            content_type=CT_APPLY_YAML,
            dry_run_all=False,
            field_manager="kubectl",
            context="ssa idempotent reapply",
        )
        rv_after_idem = self._get_cm("cm-ssa", show_managed_fields=True)["metadata"]["resourceVersion"]
        expect(
            rv_after_idem == rv1,
            f"idempotent SSA re-apply bumped resourceVersion ({rv1} -> {rv_after_idem})",
        )

        # 4. Shared ownership + release vs field removal:
        #    co-owner applies identical .data.b -> shared ownership (no conflict).
        r_co = self.run_kubectl(
            "apply", "--server-side", "--field-manager=co-owner", "-n", self.ns, "-f", str(b_only_file)
        )
        expect(r_co.returncode == 0, f"shared ownership apply failed: {r_co.stderr}")
        mfs_shared = self._get_cm("cm-ssa", show_managed_fields=True)["metadata"]["managedFields"]
        expect(
            _owns_data(mfs_shared, "kubectl", "b") and _owns_data(mfs_shared, "co-owner", "b"),
            f"expected shared ownership of .data.b: {mfs_shared}",
        )

        #    kubectl drops .data.b -> co-owner still owns it, so .data.b remains in object.
        r_rel = self.run_kubectl("apply", "--server-side", "-n", self.ns, "-f", str(a_only_file))
        expect(r_rel.returncode == 0, f"release field failed: {r_rel.stderr}")
        obj_rel = self._get_cm("cm-ssa", show_managed_fields=True)
        expect(obj_rel.get("data") == {"a": "1", "b": "2"}, f"shared field dropped prematurely: {obj_rel}")
        mfs_rel = obj_rel["metadata"]["managedFields"]
        expect(
            not _owns_data(mfs_rel, "kubectl", "b") and _owns_data(mfs_rel, "co-owner", "b"),
            f"kubectl should have released .data.b while co-owner keeps it: {mfs_rel}",
        )

        #    co-owner drops .data.b -> last owner released it, so .data.b is deleted.
        r_rm_b = self.run_kubectl(
            "apply", "--server-side", "--field-manager=co-owner", "-n", self.ns, "-f", str(empty_file)
        )
        expect(r_rm_b.returncode == 0, f"co-owner drop .data.b failed: {r_rm_b.stderr}")
        obj_rm_b = self._get_cm("cm-ssa", show_managed_fields=True)
        expect(obj_rm_b.get("data") == {"a": "1"}, f".data.b should have been removed: {obj_rm_b}")

        #    kubectl drops .data.a -> sole owner drops field cleanly.
        r_rm_a = self.run_kubectl("apply", "--server-side", "-n", self.ns, "-f", str(empty_file))
        expect(r_rm_a.returncode == 0, f"sole owner drop .data.a failed: {r_rm_a.stderr}")
        obj_rm_a = self._get_cm("cm-ssa", show_managed_fields=True)
        expect(not obj_rm_a.get("data"), f".data.a should have been removed: {obj_rm_a}")

        return "SSA create, FieldsV1/hidden-default, 0-RV-bump idempotency, shared ownership release & sole drop OK"

    def test_02_ssa_multi_manager_conflicts_disjoint_and_force_conflicts(self) -> str:
        cm_path = f"/api/v1/namespaces/{self.ns}/configmaps/cm-conflict"

        a_file = self._write_json(
            "conflict/mgr-a.json",
            _cm("cm-conflict", {"a": "from-a"}, labels={"owner": "a"}),
        )
        b_conflict_file = self._write_json(
            "conflict/mgr-b-conflict.json",
            _cm("cm-conflict", {"a": "from-b"}),
        )
        b_disjoint_file = self._write_json(
            "conflict/mgr-b-disjoint.json",
            _cm("cm-conflict", {"b": "from-b"}, labels={"extra": "b"}),
        )
        b_force_file = self._write_json(
            "conflict/mgr-b-force.json",
            _cm("cm-conflict", {"a": "forced-by-b", "b": "from-b"}, labels={"extra": "b"}),
        )

        # 1. Manager A creates object owning .data.a and .metadata.labels.owner.
        r_a = self.run_kubectl("apply", "--server-side", "--field-manager=mgr-a", "-n", self.ns, "-f", str(a_file))
        expect(r_a.returncode == 0, f"mgr-a apply failed: {r_a.stderr}")
        snap_before = self._cm_snapshot("cm-conflict")

        # 2. Manager B conflicts on .data.a without --force-conflicts -> 409 Conflict naming mgr-a & .data.a.
        self.server.clear_requests()
        r_conf = self.run_kubectl(
            "apply", "--server-side", "--field-manager=mgr-b", "-n", self.ns, "-f", str(b_conflict_file)
        )
        expect(
            0 < r_conf.returncode < 124,
            f"conflict expected normal error exit (0 < rc < 124), got rc={r_conf.returncode} stderr={r_conf.stderr!r}",
        )
        expect(
            "Apply failed with 1 conflict" in r_conf.stderr
            and 'conflict with "mgr-a"' in r_conf.stderr
            and ".data.a" in r_conf.stderr,
            f"conflict stderr missing expected manager/field details: {r_conf.stderr!r}",
        )
        self._expect_request(
            self.server.get_requests(),
            method="PATCH",
            path=cm_path,
            statuses=(409,),
            content_type=CT_APPLY_YAML,
            dry_run_all=False,
            field_manager="mgr-b",
            force=False,
            context="ssa conflict 409",
        )
        snap_after_conflict = self._cm_snapshot("cm-conflict")
        expect(
            snap_after_conflict == snap_before,
            f"conflicting SSA mutated object: before={snap_before} after={snap_after_conflict}",
        )

        # 3. Manager B applies disjoint .data.b and .metadata.labels.extra -> succeeds cleanly.
        self.server.clear_requests()
        r_disj = self.run_kubectl(
            "apply", "--server-side", "--field-manager=mgr-b", "-n", self.ns, "-f", str(b_disjoint_file)
        )
        expect(r_disj.returncode == 0, f"disjoint apply failed: {r_disj.stderr}")
        self._expect_request(
            self.server.get_requests(),
            method="PATCH",
            path=cm_path,
            statuses=(200,),
            content_type=CT_APPLY_YAML,
            dry_run_all=False,
            field_manager="mgr-b",
            force=False,
            context="ssa disjoint apply",
        )
        obj_disj = self._get_cm("cm-conflict", show_managed_fields=True)
        expect(obj_disj.get("data") == {"a": "from-a", "b": "from-b"}, f"disjoint data mismatch: {obj_disj}")
        expect(
            obj_disj["metadata"].get("labels") == {"owner": "a", "extra": "b"},
            f"disjoint labels mismatch: {obj_disj['metadata']}",
        )
        mfs_disj = obj_disj["metadata"]["managedFields"]
        expect(
            _owns_data(mfs_disj, "mgr-a", "a")
            and _owns_label(mfs_disj, "mgr-a", "owner")
            and _owns_data(mfs_disj, "mgr-b", "b")
            and _owns_label(mfs_disj, "mgr-b", "extra"),
            f"unexpected disjoint managedFields: {mfs_disj}",
        )

        # 4. Manager B takes ownership of .data.a with --force-conflicts.
        self.server.clear_requests()
        r_force = self.run_kubectl(
            "apply",
            "--server-side",
            "--field-manager=mgr-b",
            "--force-conflicts",
            "-n",
            self.ns,
            "-f",
            str(b_force_file),
        )
        expect(r_force.returncode == 0, f"force-conflicts apply failed: {r_force.stderr}")
        expect("configmap/cm-conflict serverside-applied" in r_force.stdout, r_force.stdout)
        self._expect_request(
            self.server.get_requests(),
            method="PATCH",
            path=cm_path,
            statuses=(200,),
            content_type=CT_APPLY_YAML,
            dry_run_all=False,
            field_manager="mgr-b",
            force=True,
            context="ssa force-conflicts",
        )
        obj_force = self._get_cm("cm-conflict", show_managed_fields=True)
        expect(
            obj_force.get("data") == {"a": "forced-by-b", "b": "from-b"},
            f"forced data mismatch: {obj_force}",
        )
        mfs_force = obj_force["metadata"]["managedFields"]
        expect(
            _owns_data(mfs_force, "mgr-b", "a")
            and _owns_data(mfs_force, "mgr-b", "b")
            and not _owns_data(mfs_force, "mgr-a", "a")
            and _owns_label(mfs_force, "mgr-a", "owner"),
            f"unexpected managedFields after --force-conflicts: {mfs_force}",
        )
        return "409 conflict naming mgr-a/.data.a (object untouched), disjoint merge, and --force-conflicts ownership transfer OK"

    def test_03_ssa_csa_to_ssa_migration_configmap_and_deployment(self) -> str:
        # Part A: ConfigMap CSA -> SSA migration (default manager).
        cm_mig_path = f"/api/v1/namespaces/{self.ns}/configmaps/cm-mig"
        cm_v1 = self._write_json(
            "migrate/cm-v1.json",
            _cm("cm-mig", {"keep": "1", "drop": "2", "edit": "v1"}, labels={"stage": "csa"}),
        )
        cm_v2 = self._write_json(
            "migrate/cm-v2.json",
            _cm("cm-mig", {"keep": "1", "edit": "v2", "added": "3"}, labels={"stage": "ssa"}),
        )
        cm_v3 = self._write_json(
            "migrate/cm-v3.json",
            _cm("cm-mig", {"keep": "1", "added": "3"}, labels={"stage": "ssa"}),
        )

        r_csa = self.run_kubectl("apply", "-n", self.ns, "-f", str(cm_v1))
        expect(r_csa.returncode == 0, f"CSA create cm-mig failed: {r_csa.stderr}")
        obj_csa = self._get_cm("cm-mig", show_managed_fields=True)
        expect(
            LAST_APPLIED_ANNOTATION in (obj_csa["metadata"].get("annotations") or {}),
            f"CSA create missing last-applied annotation: {obj_csa['metadata']}",
        )
        mfs_csa = obj_csa["metadata"].get("managedFields") or []
        expect(
            any(m.get("manager") == "kubectl-client-side-apply" and m.get("operation") == "Update" for m in mfs_csa),
            f"expected kubectl-client-side-apply Update entry: {mfs_csa}",
        )

        self.server.clear_requests()
        r_mig = self.run_kubectl("apply", "--server-side", "-n", self.ns, "-f", str(cm_v2))
        expect(r_mig.returncode == 0, f"CSA->SSA migration failed without --force-conflicts: {r_mig.stderr}")
        expect("configmap/cm-mig serverside-applied" in r_mig.stdout, r_mig.stdout)
        self._expect_request(
            self.server.get_requests(),
            method="PATCH",
            path=cm_mig_path,
            statuses=(200,),
            content_type=CT_APPLY_YAML,
            dry_run_all=False,
            field_manager="kubectl",
            force=False,
            context="CSA->SSA migration PATCH",
        )
        obj_mig = self._get_cm("cm-mig", show_managed_fields=True)
        expect(
            obj_mig.get("data") == {"keep": "1", "edit": "v2", "added": "3"},
            f"CSA->SSA migration data mismatch (expected 'drop' removed): {obj_mig.get('data')}",
        )
        expect(
            obj_mig["metadata"].get("labels") == {"stage": "ssa"},
            f"CSA->SSA migration labels mismatch: {obj_mig['metadata'].get('labels')}",
        )
        mfs_mig = obj_mig["metadata"].get("managedFields") or []
        expect(
            _owns_data(mfs_mig, "kubectl", "keep")
            and _owns_data(mfs_mig, "kubectl", "edit")
            and _owns_data(mfs_mig, "kubectl", "added")
            and _owns_label(mfs_mig, "kubectl", "stage"),
            f"migrated managedFields missing expected kubectl ownership: {mfs_mig}",
        )
        expect(
            not any(m.get("manager") == "kubectl-client-side-apply" for m in mfs_mig),
            f"stale kubectl-client-side-apply entry remained after migration: {mfs_mig}",
        )

        # Follow-up SSA apply drops `edit` cleanly without conflicts, and LastAppliedUpdater keeps annotation in sync.
        la_after_mig = json.loads(
            (obj_mig["metadata"].get("annotations") or {}).get(LAST_APPLIED_ANNOTATION) or "{}"
        )
        expect(
            la_after_mig.get("data") == {"keep": "1", "edit": "v2", "added": "3"},
            f"LastAppliedUpdater did not sync annotation after CSA->SSA migration: {la_after_mig}",
        )
        r_mig_drop = self.run_kubectl("apply", "--server-side", "-n", self.ns, "-f", str(cm_v3))
        expect(r_mig_drop.returncode == 0, f"post-migration field drop failed: {r_mig_drop.stderr}")
        obj_mig_drop = self._get_cm("cm-mig", show_managed_fields=True)
        expect(
            obj_mig_drop.get("data") == {"keep": "1", "added": "3"},
            f"post-migration drop failed to remove 'edit': {obj_mig_drop.get('data')}",
        )

        # Out-of-band edit protection during CSA->SSA migration:
        # `oob-writer` modifies `.data.a` after CSA; `kubectl apply --server-side` modifying
        # BOTH `.data.a` (OOB-modified) and `.data.b` (unchanged CSA) MUST conflict ONLY on `.data.a`.
        oob_v1 = self._write_json("migrate/cm-oob-v1.json", _cm("cm-mig-oob", {"a": "1", "b": "2"}))
        oob_v2 = self._write_json("migrate/cm-oob-v2.json", _cm("cm-mig-oob", {"a": "ssa-a", "b": "ssa-b"}))
        expect(self.run_kubectl("apply", "-n", self.ns, "-f", str(oob_v1)).returncode == 0, "CSA create cm-mig-oob failed")
        expect(
            self.run_kubectl(
                "patch",
                "configmap",
                "cm-mig-oob",
                "-n",
                self.ns,
                "--field-manager=oob-writer",
                "--type=merge",
                "-p",
                '{"data":{"a":"from-oob"}}',
            ).returncode
            == 0,
            "oob patch cm-mig-oob failed",
        )
        r_oob_conf = self.run_kubectl("apply", "--server-side", "-n", self.ns, "-f", str(oob_v2))
        expect(
            0 < r_oob_conf.returncode < 124,
            f"OOB-modified CSA migration expected conflict, got rc={r_oob_conf.returncode} stderr={r_oob_conf.stderr!r}",
        )
        expect(
            "Apply failed with 1 conflict" in r_oob_conf.stderr
            and 'conflict with "oob-writer"' in r_oob_conf.stderr
            and ".data.a" in r_oob_conf.stderr
            and ".data.b" not in r_oob_conf.stderr,
            f"expected filtered conflict only on oob-writer/.data.a: {r_oob_conf.stderr!r}",
        )

        # Part B: ConfigMap CSA -> SSA migration with explicit --field-manager:
        # Upstream LastAppliedManager intentionally opts out for non-`kubectl` managers,
        # so changing values without --force-conflicts returns 409, and --force-conflicts
        # upgrades ownership cleanly so subsequent field drops need no --force-conflicts.
        cm_custom_v1 = self._write_json("migrate/cm-custom-v1.json", _cm("cm-mig-custom", {"k1": "1", "k2": "2"}))
        cm_custom_v2 = self._write_json("migrate/cm-custom-v2.json", _cm("cm-mig-custom", {"k1": "changed", "k3": "3"}))
        cm_custom_v3 = self._write_json("migrate/cm-custom-v3.json", _cm("cm-mig-custom", {"k1": "changed"}))
        r_ccsa = self.run_kubectl(
            "apply", "--field-manager=custom-mig", "-n", self.ns, "-f", str(cm_custom_v1)
        )
        expect(r_ccsa.returncode == 0, f"custom CSA create failed: {r_ccsa.stderr}")
        mfs_ccsa = self._get_cm("cm-mig-custom", show_managed_fields=True)["metadata"].get("managedFields") or []
        expect(
            any(m.get("manager") == "custom-mig" and m.get("operation") == "Update" for m in mfs_ccsa),
            f"expected custom-mig Update entry: {mfs_ccsa}",
        )
        r_cmig_conf = self.run_kubectl(
            "apply", "--server-side", "--field-manager=custom-mig", "-n", self.ns, "-f", str(cm_custom_v2)
        )
        expect(
            0 < r_cmig_conf.returncode < 124 and 'conflict with "custom-mig"' in r_cmig_conf.stderr,
            f"expected non-kubectl manager opt-out conflict, got rc={r_cmig_conf.returncode} stderr={r_cmig_conf.stderr!r}",
        )
        r_cmig = self.run_kubectl(
            "apply",
            "--server-side",
            "--field-manager=custom-mig",
            "--force-conflicts",
            "-n",
            self.ns,
            "-f",
            str(cm_custom_v2),
        )
        expect(r_cmig.returncode == 0, f"custom-mig CSA->SSA forced migration failed: {r_cmig.stderr}")
        obj_cmig = self._get_cm("cm-mig-custom", show_managed_fields=True)
        expect(
            obj_cmig.get("data") == {"k1": "changed", "k3": "3"},
            f"custom-mig CSA->SSA migration data mismatch: {obj_cmig.get('data')}",
        )
        mfs_cmig = obj_cmig["metadata"].get("managedFields") or []
        expect(
            _owns_data(mfs_cmig, "custom-mig", "k1")
            and _owns_data(mfs_cmig, "custom-mig", "k3")
            and not any(m.get("manager") == "custom-mig" and m.get("operation") == "Update" for m in mfs_cmig),
            f"custom-mig managedFields not upgraded cleanly: {mfs_cmig}",
        )
        r_cmig_drop = self.run_kubectl(
            "apply", "--server-side", "--field-manager=custom-mig", "-n", self.ns, "-f", str(cm_custom_v3)
        )
        expect(r_cmig_drop.returncode == 0, f"custom-mig post-migration drop failed: {r_cmig_drop.stderr}")
        expect(
            self._get_cm("cm-mig-custom").get("data") == {"k1": "changed"},
            "custom-mig post-migration drop failed to remove k3",
        )

        # Part C: Deployment CSA -> SSA migration + strategic list-map merge (containers & env by `name`).
        dep_path = f"/apis/apps/v1/namespaces/{self.ns}/deployments/dep-mig"
        dep_v1 = self._write_json(
            "migrate/dep-v1.json",
            _deployment(
                "dep-mig",
                replicas=1,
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
            "migrate/dep-v2.json",
            _deployment(
                "dep-mig",
                replicas=2,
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
        dep_sidecar = self._write_json(
            "migrate/dep-sidecar.json",
            _deployment(
                "dep-mig",
                replicas=None,
                include_selector=False,
                labels={"sidecar": "enabled"},
                containers=[
                    {
                        "name": "sidecar",
                        "image": "registry.k8s.io/pause:3.10.1",
                    }
                ],
            ),
        )
        dep_sidecar_conflict = self._write_json(
            "migrate/dep-sidecar-conflict.json",
            _deployment(
                "dep-mig",
                replicas=None,
                include_selector=False,
                containers=[
                    {
                        "name": "app",
                        "image": "registry.k8s.io/pause:3.9",
                    }
                ],
            ),
        )
        dep_v3 = self._write_json(
            "migrate/dep-v3.json",
            _deployment(
                "dep-mig",
                replicas=3,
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

        expect(self.run_kubectl("apply", "-n", self.ns, "-f", str(dep_v1)).returncode == 0, "CSA deploy v1 failed")

        self.server.clear_requests()
        r_dep_mig = self.run_kubectl("apply", "--server-side", "-n", self.ns, "-f", str(dep_v2))
        expect(r_dep_mig.returncode == 0, f"Deployment CSA->SSA migration failed: {r_dep_mig.stderr}")
        self._expect_request(
            self.server.get_requests(),
            method="PATCH",
            path=dep_path,
            statuses=(200,),
            content_type=CT_APPLY_YAML,
            dry_run_all=False,
            field_manager="kubectl",
            force=False,
            context="Deployment CSA->SSA migration",
        )
        rg_dep1 = self.run_kubectl("get", "deployment", "dep-mig", "-n", self.ns, "-o", "json", "--show-managed-fields")
        expect(rg_dep1.returncode == 0, rg_dep1.stderr)
        dep_obj1 = json.loads(rg_dep1.stdout)
        expect(dep_obj1["spec"]["replicas"] == 2, f"unexpected replicas after migration: {dep_obj1['spec']}")
        app_envs1 = {
            e["name"]: e["value"]
            for e in dep_obj1["spec"]["template"]["spec"]["containers"][0].get("env", [])
        }
        expect(app_envs1 == {"KEEP": "1", "ADDED": "3"}, f"Deployment CSA->SSA env mismatch: {app_envs1}")

        # Second field manager adds a distinct container merged by `name` (list-map key).
        r_side = self.run_kubectl(
            "apply", "--server-side", "--field-manager=sidecar-mgr", "-n", self.ns, "-f", str(dep_sidecar)
        )
        expect(r_side.returncode == 0, f"sidecar-mgr SSA merge failed: {r_side.stderr}")
        rg_dep2 = self.run_kubectl("get", "deployment", "dep-mig", "-n", self.ns, "-o", "json", "--show-managed-fields")
        expect(rg_dep2.returncode == 0, rg_dep2.stderr)
        dep_obj2 = json.loads(rg_dep2.stdout)
        containers_by_name = {c["name"]: c for c in dep_obj2["spec"]["template"]["spec"]["containers"]}
        expect(
            sorted(containers_by_name) == ["app", "sidecar"],
            f"expected both app and sidecar containers merged by name: {sorted(containers_by_name)}",
        )
        dep_mfs = dep_obj2["metadata"].get("managedFields") or []
        expect(
            _owns_container(dep_mfs, "kubectl", "app") and _owns_container(dep_mfs, "sidecar-mgr", "sidecar"),
            f"expected per-container managedFields ownership: {dep_mfs}",
        )

        # sidecar-mgr conflicting on kubectl's container `app` fails with 409 naming kubectl.
        self.server.clear_requests()
        r_sconf = self.run_kubectl(
            "apply", "--server-side", "--field-manager=sidecar-mgr", "-n", self.ns, "-f", str(dep_sidecar_conflict)
        )
        expect(
            0 < r_sconf.returncode < 124,
            f"container conflict expected normal error exit, got rc={r_sconf.returncode} stderr={r_sconf.stderr!r}",
        )
        expect(
            'conflict with "kubectl"' in r_sconf.stderr and "image" in r_sconf.stderr,
            f"container conflict stderr missing kubectl/image: {r_sconf.stderr!r}",
        )
        self._expect_request(
            self.server.get_requests(),
            method="PATCH",
            path=dep_path,
            statuses=(409,),
            content_type=CT_APPLY_YAML,
            dry_run_all=False,
            field_manager="sidecar-mgr",
            force=False,
            context="Deployment container conflict 409",
        )

        # kubectl updates `app` (still omitting `sidecar`) -> `sidecar` preserved untouched!
        r_dep3 = self.run_kubectl("apply", "--server-side", "-n", self.ns, "-f", str(dep_v3))
        expect(r_dep3.returncode == 0, f"kubectl update dep v3 failed: {r_dep3.stderr}")
        rg_dep3 = self.run_kubectl("get", "deployment", "dep-mig", "-n", self.ns, "-o", "json")
        expect(rg_dep3.returncode == 0, rg_dep3.stderr)
        dep_obj3 = json.loads(rg_dep3.stdout)
        expect(dep_obj3["spec"]["replicas"] == 3, dep_obj3["spec"])
        names3 = sorted(c["name"] for c in dep_obj3["spec"]["template"]["spec"]["containers"])
        expect(names3 == ["app", "sidecar"], f"sidecar dropped when kubectl updated app: {names3}")

        return "CSA->SSA migration (default + explicit --field-manager) + Deployment containers/env list-map merge OK"

    def test_04_ssa_diff_dry_run_and_strict_validation(self) -> str:
        cm_path = f"/api/v1/namespaces/{self.ns}/configmaps/cm-diff"
        new_path = f"/api/v1/namespaces/{self.ns}/configmaps/cm-diff-new"

        base_file = self._write_json("diff/cm-base.json", _cm("cm-diff", {"a": "1", "b": "2"}))
        changed_file = self._write_json("diff/cm-changed.json", _cm("cm-diff", {"a": "changed", "b": "2", "c": "3"}))
        conflict_file = self._write_json("diff/cm-conflict.json", _cm("cm-diff", {"a": "clash"}))
        new_file = self._write_json("diff/cm-new.json", _cm("cm-diff-new", {"fresh": "yes"}))
        unknown_kind_file = self._write_json(
            "diff/unknown-kind.json",
            {"apiVersion": "v1", "kind": "NoSuchKind", "metadata": {"name": "bad-ssa-diff"}},
        )
        bad_strict_file = self._write_json("diff/bad-strict.json", {**_cm("cm-bad-strict"), "bogus": True})

        r_seed = self.run_kubectl(
            "apply", "--server-side", "--field-manager=diff-mgr", "-n", self.ns, "-f", str(base_file)
        )
        expect(r_seed.returncode == 0, f"seed cm-diff failed: {r_seed.stderr}")
        snap_before = self._cm_snapshot("cm-diff")

        # 1. `kubectl diff --server-side` unchanged: exit 0, empty stdout, PATCH dryRun=All + apply-patch+yaml, zero mutation.
        self.server.clear_requests()
        rd0 = self.run_kubectl(
            "diff", "--server-side", "--field-manager=diff-mgr", "-n", self.ns, "-f", str(base_file)
        )
        expect(rd0.returncode == 0, f"diff --server-side unchanged expected rc=0, got rc={rd0.returncode}: {rd0.stderr}")
        expect(rd0.stdout.strip() == "", f"diff --server-side unchanged expected empty stdout, got: {rd0.stdout!r}")
        reqs0 = self.server.get_requests()
        self._expect_request(
            reqs0,
            method="PATCH",
            path=cm_path,
            statuses=(200,),
            content_type=CT_APPLY_YAML,
            dry_run_all=True,
            field_manager="diff-mgr",
            context="diff --server-side unchanged",
        )
        self._expect_no_live_writes(reqs0, "diff --server-side unchanged")
        expect(self._cm_snapshot("cm-diff") == snap_before, "diff --server-side unchanged mutated live object")

        # 2. `kubectl diff --server-side` changed: exit 1, unified diff, PATCH dryRun=All + apply-patch+yaml, zero mutation.
        self.server.clear_requests()
        rd1 = self.run_kubectl(
            "diff", "--server-side", "--field-manager=diff-mgr", "-n", self.ns, "-f", str(changed_file)
        )
        expect(rd1.returncode == 1, f"diff --server-side changed expected rc=1, got rc={rd1.returncode} stderr={rd1.stderr!r}")
        expect('-  a: "1"' in rd1.stdout and "+  a: changed" in rd1.stdout, f"unexpected diff stdout:\n{rd1.stdout}")
        expect('+  c: "3"' in rd1.stdout, f"missing added key in diff stdout:\n{rd1.stdout}")
        reqs1 = self.server.get_requests()
        self._expect_request(
            reqs1,
            method="PATCH",
            path=cm_path,
            statuses=(200,),
            content_type=CT_APPLY_YAML,
            dry_run_all=True,
            field_manager="diff-mgr",
            context="diff --server-side changed",
        )
        self._expect_no_live_writes(reqs1, "diff --server-side changed")
        expect(self._cm_snapshot("cm-diff") == snap_before, "diff --server-side changed mutated live object")

        # 3. `kubectl diff --server-side` brand-new object: exit 1, PATCH dryRun=All + apply-patch+yaml, not created.
        self.server.clear_requests()
        rd_new = self.run_kubectl(
            "diff", "--server-side", "--field-manager=diff-mgr", "-n", self.ns, "-f", str(new_file)
        )
        expect(rd_new.returncode == 1, f"diff --server-side new expected rc=1, got rc={rd_new.returncode} stderr={rd_new.stderr!r}")
        expect("+  name: cm-diff-new" in rd_new.stdout, f"unexpected new diff stdout:\n{rd_new.stdout}")
        reqs_new = self.server.get_requests()
        self._expect_request(
            reqs_new,
            method="PATCH",
            path=new_path,
            statuses=(200, 201),
            content_type=CT_APPLY_YAML,
            dry_run_all=True,
            field_manager="diff-mgr",
            context="diff --server-side new",
        )
        self._expect_no_live_writes(reqs_new, "diff --server-side new")
        rg_new = self.run_kubectl("get", "configmap", "cm-diff-new", "-n", self.ns)
        expect(
            0 < rg_new.returncode < 124 and "not found" in rg_new.stderr.lower(),
            f"diff --server-side created cm-diff-new: rc={rg_new.returncode} stderr={rg_new.stderr!r}",
        )

        # 4. `kubectl diff --server-side` conflict without --force-conflicts: normal error exit (>1, <124) & 409 dryRun=All.
        self.server.clear_requests()
        rd_conf = self.run_kubectl(
            "diff", "--server-side", "--field-manager=other-mgr", "-n", self.ns, "-f", str(conflict_file)
        )
        expect(
            1 < rd_conf.returncode < 124,
            f"diff --server-side conflict expected error exit (1 < rc < 124), got rc={rd_conf.returncode} stderr={rd_conf.stderr!r}",
        )
        expect(
            'conflict with "diff-mgr"' in rd_conf.stderr and ".data.a" in rd_conf.stderr,
            f"diff --server-side conflict stderr missing diff-mgr/.data.a: {rd_conf.stderr!r}",
        )
        reqs_conf = self.server.get_requests()
        self._expect_request(
            reqs_conf,
            method="PATCH",
            path=cm_path,
            statuses=(409,),
            content_type=CT_APPLY_YAML,
            dry_run_all=True,
            field_manager="other-mgr",
            force=False,
            context="diff --server-side conflict 409",
        )
        self._expect_no_live_writes(reqs_conf, "diff --server-side conflict")
        expect(self._cm_snapshot("cm-diff") == snap_before, "diff --server-side conflict mutated live object")

        # 5. `kubectl diff --server-side` unknown kind: normal error exit (1 < rc < 124).
        rd_unk = self.run_kubectl("diff", "--server-side", "-n", self.ns, "-f", str(unknown_kind_file))
        expect(
            1 < rd_unk.returncode < 124,
            f"diff --server-side unknown kind expected error exit (1 < rc < 124), got rc={rd_unk.returncode} stderr={rd_unk.stderr!r}",
        )
        expect("NoSuchKind" in rd_unk.stderr, f"unexpected unknown-kind diff stderr: {rd_unk.stderr!r}")

        # 6. `kubectl apply --server-side --dry-run=server` on existing & brand-new objects.
        self.server.clear_requests()
        rdr = self.run_kubectl(
            "apply",
            "--server-side",
            "--dry-run=server",
            "--field-manager=diff-mgr",
            "-n",
            self.ns,
            "-f",
            str(changed_file),
            "-o",
            "json",
        )
        expect(rdr.returncode == 0, f"apply --server-side --dry-run=server failed: {rdr.stderr}")
        preview = json.loads(rdr.stdout)
        expect(preview.get("data") == {"a": "changed", "b": "2", "c": "3"}, f"unexpected dry-run preview: {preview}")
        reqs_dr = self.server.get_requests()
        self._expect_request(
            reqs_dr,
            method="PATCH",
            path=cm_path,
            statuses=(200,),
            content_type=CT_APPLY_YAML,
            dry_run_all=True,
            field_manager="diff-mgr",
            context="apply --server-side --dry-run=server existing",
        )
        self._expect_no_live_writes(reqs_dr, "apply --server-side --dry-run=server existing")
        expect(self._cm_snapshot("cm-diff") == snap_before, "apply --server-side --dry-run=server mutated live object")

        self.server.clear_requests()
        rdr_new = self.run_kubectl(
            "apply",
            "--server-side",
            "--dry-run=server",
            "--field-manager=diff-mgr",
            "-n",
            self.ns,
            "-f",
            str(new_file),
            "-o",
            "json",
        )
        expect(rdr_new.returncode == 0, f"apply --server-side --dry-run=server new failed: {rdr_new.stderr}")
        expect(json.loads(rdr_new.stdout)["metadata"]["name"] == "cm-diff-new", rdr_new.stdout)
        reqs_dr_new = self.server.get_requests()
        self._expect_request(
            reqs_dr_new,
            method="PATCH",
            path=new_path,
            statuses=(200, 201),
            content_type=CT_APPLY_YAML,
            dry_run_all=True,
            field_manager="diff-mgr",
            context="apply --server-side --dry-run=server new",
        )
        self._expect_no_live_writes(reqs_dr_new, "apply --server-side --dry-run=server new")
        rg_new2 = self.run_kubectl("get", "configmap", "cm-diff-new", "-n", self.ns)
        expect(
            0 < rg_new2.returncode < 124 and "not found" in rg_new2.stderr.lower(),
            f"apply --server-side --dry-run=server created cm-diff-new: rc={rg_new2.returncode} stderr={rg_new2.stderr!r}",
        )

        # 7. `kubectl apply --server-side --validate=strict` rejects unknown field.
        r_bad = self.run_kubectl(
            "apply", "--server-side", "--validate=strict", "-n", self.ns, "-f", str(bad_strict_file)
        )
        expect(
            0 < r_bad.returncode < 124,
            f"strict validation expected normal error exit (0 < rc < 124), got rc={r_bad.returncode} stderr={r_bad.stderr!r}",
        )
        expect("bogus" in r_bad.stderr, f"strict validation stderr missing 'bogus': {r_bad.stderr!r}")
        rg_bad = self.run_kubectl("get", "configmap", "cm-bad-strict", "-n", self.ns)
        expect(
            0 < rg_bad.returncode < 124 and "not found" in rg_bad.stderr.lower(),
            f"cm-bad-strict should not exist after strict validation failure: rc={rg_bad.returncode} stderr={rg_bad.stderr!r}",
        )

        return (
            "diff --server-side (unchanged=0, changed=1, new=1, conflict>1, unknown-kind>1) + "
            "--dry-run=server + --validate=strict OK (verified dryRun=All, apply-patch+yaml, zero mutation)"
        )

    def run_all(self) -> bool:
        tests = [
            (
                "ssa-create-managed-fields-ownership-and-idempotency",
                self.test_01_ssa_create_managed_fields_ownership_and_idempotency,
            ),
            (
                "ssa-multi-manager-conflicts-disjoint-and-force-conflicts",
                self.test_02_ssa_multi_manager_conflicts_disjoint_and_force_conflicts,
            ),
            (
                "ssa-csa-to-ssa-migration-configmap-and-deployment",
                self.test_03_ssa_csa_to_ssa_migration_configmap_and_deployment,
            ),
            (
                "ssa-diff-dry-run-and-strict-validation",
                self.test_04_ssa_diff_dry_run_and_strict_validation,
            ),
        ]
        for name, fn in tests:
            self.check(name, fn)
        return self.failed == 0


GOLDEN_APPLY_SSA_DIR = (
    SKEW_DIR / "golden" / "kube-apiserver-v1.37.3" / "control-plane" / "apply-ssa"
)

# Frozen independent 29-step baseline for `GROUPS["apply-ssa"]`, cross-checked
# against the pinned upstream kube-apiserver v1.37.3 golden transcripts so
# removing a step from `group.build()` can never silently lower the threshold.
EXPECTED_APPLY_SSA_STEP_IDS: frozenset[str] = frozenset(
    {
        "files",
        "ssa-create",
        "ssa-managed-fields",
        "ssa-managed-fields-hidden",
        "ssa-managed-fields-hidden-yaml",
        "ssa-managed-fields-shown-yaml",
        "ssa-managed-fields-raw",
        "ssa-reapply",
        "ssa-conflict",
        "ssa-force-conflicts",
        "ssa-force-verify",
        "ssa-shared-ownership",
        "ssa-shared-verify",
        "ssa-release-field",
        "ssa-release-verify",
        "ssa-remove-field",
        "ssa-remove-verify",
        "ssa-diff-changed",
        "ssa-diff-unchanged",
        "ssa-dry-run",
        "ssa-dry-run-not-persisted",
        "ssa-strict-validation",
        "ssa-deployment",
        "ssa-deployment-defaults",
        "migrate-csa-create",
        "migrate-csa-managers",
        "migrate-to-ssa",
        "migrate-verify",
        "migrate-back-to-csa",
    }
)


def _expected_apply_ssa_baseline(
    slots: list[str],
) -> tuple[frozenset[str], dict[str, int], frozenset[str]]:
    """Return `(expected_step_ids, golden_rcs, require_zero_rc_ids)` validated
    independently against both `EXPECTED_APPLY_SSA_STEP_IDS` (29 steps) and the
    pinned golden transcripts in `GOLDEN_APPLY_SSA_DIR`."""
    expect(
        len(EXPECTED_APPLY_SSA_STEP_IDS) == 29,
        f"expected 29 frozen baseline apply-ssa steps, got {len(EXPECTED_APPLY_SSA_STEP_IDS)}",
    )
    golden_rcs: dict[str, int] | None = None
    for slot in slots:
        golden_path = GOLDEN_APPLY_SSA_DIR / f"kubectl-{slot}.json"
        expect(
            golden_path.is_file(),
            f"missing pinned golden apply-ssa transcript for slot {slot}: {golden_path}",
        )
        golden = json.loads(golden_path.read_text())
        golden_steps = golden.get("steps") or []
        golden_ids = [str(s.get("id", "")) for s in golden_steps]
        golden_set = frozenset(golden_ids)
        expect(
            len(golden_ids) == len(golden_set),
            f"pinned golden {golden_path.name} has duplicate step IDs",
        )
        expect(
            golden_set == EXPECTED_APPLY_SSA_STEP_IDS,
            f"pinned golden {golden_path.name} step IDs drifted from frozen 29-step baseline: "
            f"missing={sorted(EXPECTED_APPLY_SSA_STEP_IDS - golden_set)} "
            f"extra={sorted(golden_set - EXPECTED_APPLY_SSA_STEP_IDS)}",
        )
        slot_rcs: dict[str, int] = {}
        for s in golden_steps:
            sid = str(s["id"])
            expect(
                s.get("status") == "pass",
                f"pinned golden {golden_path.name}/{sid} has non-pass status {s.get('status')!r}",
            )
            rc_val = s.get("rc")
            expect(
                isinstance(rc_val, int),
                f"pinned golden {golden_path.name}/{sid} missing integer rc: {rc_val!r}",
            )
            slot_rcs[sid] = rc_val
        if golden_rcs is None:
            golden_rcs = slot_rcs
        else:
            expect(
                slot_rcs == golden_rcs,
                f"pinned golden {golden_path.name} rc map differs across slots: {slot_rcs} vs {golden_rcs}",
            )

    if golden_rcs is None:
        raise AssertionError("no kubectl slots selected for apply-ssa baseline")

    group = GROUPS["apply-ssa"]
    all_steps = group.build()
    all_ids = [s.id for s in all_steps]
    seen_ids = frozenset(all_ids)
    expect(
        len(all_ids) == len(seen_ids),
        f"GROUPS['apply-ssa'] has duplicate step IDs: {len(all_ids)} steps vs {len(seen_ids)} unique",
    )
    expect(
        seen_ids == EXPECTED_APPLY_SSA_STEP_IDS,
        f"GROUPS['apply-ssa'].build() drifted from 29-step golden baseline: "
        f"missing={sorted(EXPECTED_APPLY_SSA_STEP_IDS - seen_ids)} "
        f"extra={sorted(seen_ids - EXPECTED_APPLY_SSA_STEP_IDS)}",
    )
    unconstrained_rc_ids = frozenset(
        s.id for s in all_steps if getattr(s, "rc", 0) is None
    ) | frozenset({"migrate-back-to-csa"})
    for sid in sorted(unconstrained_rc_ids):
        expect(
            golden_rcs.get(sid) == 0,
            f"expected pinned golden rc == 0 for {sid}, got {golden_rcs.get(sid)!r}",
        )
    return EXPECTED_APPLY_SSA_STEP_IDS, golden_rcs, unconstrained_rc_ids


def run_registered_apply_ssa_group(
    server: HarnessServer,
    slots: list[str],
    bins: dict[str, tuple[str, Path]],
    versions: dict,
    workdir: Path,
    guard: SignalGuard,
    *,
    verbose: bool = False,
) -> tuple[int, int, list[str]]:
    """Execute the repository's registered `apply-ssa` capability group from
    `tools/kubectl-skew-harness` (`--profile apiserver`) verbatim against the
    live `HarnessServer` for every selected kubectl slot."""
    group = GROUPS["apply-ssa"]
    expected_step_ids, golden_rcs, require_zero_rc_ids = _expected_apply_ssa_baseline(slots)
    skew_work = workdir / "skew-apply-ssa-work"
    skew_out = workdir / "skew-apply-ssa-out"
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
        f"==> [test-kubectl-apply-ssa] running registered skew-harness group '{group.name}' "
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
        failures.append(f"skew-apply-ssa: expected {len(slots)} slot results, got {len(results)}")

    seen_clients: set[str] = set()
    for row in results:
        client_id = row["client"]
        seen_clients.add(client_id)
        ver = row["version"]
        skipped = int(row.get("skip", 0))
        transcript_path = skew_out / group.name / f"{client_id}.json"
        step_failures = 0
        passed_ids: set[str] = set()
        failed_ids: set[str] = set()
        skipped_ids: set[str] = set()
        if not transcript_path.is_file():
            step_failures += 1
            failures.append(f"{client_id} ({ver}) skew-apply-ssa missing transcript: {transcript_path}")
        else:
            transcript = json.loads(transcript_path.read_text())
            if transcript.get("error"):
                step_failures += 1
                failures.append(f"{client_id} ({ver}) skew-apply-ssa prepare: {transcript['error']}")
            for step in transcript.get("steps", []):
                step_id = str(step.get("id", ""))
                status = step.get("status")
                if status == "pass":
                    step_rc = step.get("rc")
                    expected_rc = 0 if step_id in require_zero_rc_ids else golden_rcs.get(step_id)
                    if expected_rc is not None and step_rc != expected_rc:
                        failed_ids.add(step_id)
                        step_failures += 1
                        err_snip = str(step.get("stderr") or "").strip().replace("\n", " | ")[:240]
                        detail = f"expected rc={expected_rc}, got rc={step_rc!r}"
                        if err_snip:
                            detail = f"{detail} [stderr: {err_snip}]"
                        failures.append(f"{client_id} ({ver}) skew-apply-ssa/{step_id}: {detail}")
                    elif step_id in passed_ids:
                        step_failures += 1
                        failures.append(f"{client_id} ({ver}) skew-apply-ssa/{step_id}: duplicate passing step")
                    else:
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
                    failures.append(f"{client_id} ({ver}) skew-apply-ssa/{step_id}: {detail}")
                elif status == "skip":
                    skipped_ids.add(step_id)
                    step_failures += 1
                    reason = str(step.get("reason") or step.get("skip_reason") or "").strip()
                    suffix = f" ({reason})" if reason else ""
                    failures.append(f"{client_id} ({ver}) skew-apply-ssa/{step_id}: unexpectedly skipped{suffix}")
                else:
                    step_failures += 1
                    failures.append(f"{client_id} ({ver}) skew-apply-ssa/{step_id}: unexpected status {status!r}")
            unaccounted_missing = sorted(expected_step_ids - passed_ids - failed_ids - skipped_ids)
            if unaccounted_missing:
                step_failures += len(unaccounted_missing)
                failures.append(
                    f"{client_id} ({ver}) skew-apply-ssa missing expected step(s): {unaccounted_missing}"
                )
            unexpected_passed = sorted(passed_ids - expected_step_ids)
            if unexpected_passed:
                step_failures += len(unexpected_passed)
                failures.append(
                    f"{client_id} ({ver}) skew-apply-ssa unexpected step(s): {unexpected_passed}"
                )
        passed += len(passed_ids & expected_step_ids)
        if row.get("cleanup_errors"):
            for ce in row["cleanup_errors"]:
                step_failures += 1
                failures.append(f"{client_id} ({ver}) skew-apply-ssa cleanup: {ce}")
        if skipped != 0 and not skipped_ids:
            step_failures += skipped
            failures.append(f"{client_id} ({ver}) skew-apply-ssa reported {skipped} skipped step(s)")
        if (
            row["status"] != "PASS"
            or skipped != 0
            or int(row["pass"]) != len(expected_step_ids)
            or passed_ids != expected_step_ids
        ):
            if step_failures == 0:
                step_failures = max(1, int(row["fail"]), skipped)
                failures.append(
                    f"{client_id} ({ver}) skew-apply-ssa status={row['status']} "
                    f"(pass={row['pass']}/{len(expected_step_ids)}, fail={row['fail']}, skip={skipped})"
                )
        failed += step_failures

    expected_clients = {f"kubectl-{s}" for s in slots}
    if seen_clients != expected_clients:
        failed += 1
        failures.append(
            f"skew-apply-ssa client set mismatch: expected={sorted(expected_clients)} got={sorted(seen_clients)}"
        )

    if summary["overall"] != "PASS" and failed == 0:
        failed += 1
        failures.append(f"skew-apply-ssa overall status={summary['overall']}")

    return passed, failed, failures


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="RustKube Phase-1 test-kubectl-apply-ssa gate")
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
            with tempfile.TemporaryDirectory(prefix="rk-kubectl-apply-ssa-") as td:
                workdir = Path(td)
                with HarnessServer(Path(args.harness_bin), workdir, guard=guard) as server:
                    print(
                        f"==> [test-kubectl-apply-ssa] live rk-apiserver (RBAC + admission) ready at {server.url}",
                        flush=True,
                    )
                    for slot in slots:
                        ver, kbin = bins[slot]
                        print(
                            f"==> [test-kubectl-apply-ssa] testing kubectl {slot} ({ver})",
                            flush=True,
                        )
                        runner = Runner(server, slot, ver, kbin, workdir)
                        runner.run_all()
                        total_pass += runner.passed
                        total_fail += runner.failed
                        all_failures.extend(runner.failures)

                    skew_pass, skew_fail, skew_failures = run_registered_apply_ssa_group(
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
                f"test-kubectl-apply-ssa: interrupted by {signal.Signals(exc.signum).name}; "
                "harness process group cleaned up",
                file=sys.stderr,
                flush=True,
            )
            return exc.exit_code

    elapsed = round(time.monotonic() - t0, 2)
    tested = ", ".join(f"{s}={bins[s][0]}" for s in slots)
    print(
        f"==> [test-kubectl-apply-ssa] summary: {total_pass} passed, {total_fail} failed ({elapsed}s) "
        f"[{tested}]"
    )
    if all_failures:
        print("FAILURES:", file=sys.stderr)
        for f in all_failures:
            print("  -", f, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
