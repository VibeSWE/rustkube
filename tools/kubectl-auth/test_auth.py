#!/usr/bin/env python3
"""Phase-1 test-gate `test-kubectl-auth`: live unmodified `kubectl`
(v1.36 / v1.37 / v1.38 skew matrix) authentication, authorization,
ServiceAccount TokenRequest, SelfSubjectReview, SelfSubjectAccessReview,
SelfSubjectRulesReview, and impersonation verification against `rk-apiserver`.

Executes BOTH:
  1. Targeted exit-criteria E2E tests across every selected pinned `kubectl`
     slot (`1.36`, `1.37`, `1.38`), asserting server-side HTTP methods, paths,
     impersonation headers, and status codes via `/requests`.
  2. The repository's registered `GROUPS["auth"]` capability group
     (`--profile apiserver`) verbatim across all selected `kubectl` slots.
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


def expect(cond: object, msg: object = "assertion failed") -> None:
    """Always-on check that cannot be stripped by `python3 -O` / `PYTHONOPTIMIZE`."""
    if not cond:
        raise AssertionError(str(msg))


def expect_denied_rc(
    res: subprocess.CompletedProcess[str],
    context: str,
    *,
    exact: int | None = None,
) -> None:
    """Asserts a negative/denial exit code is a genuine kubectl failure,
    never a timeout (`124`), signal termination (`< 0` / `>= 128`), or `0`."""
    if exact is not None:
        expect(
            res.returncode == exact,
            f"{context}: expected rc={exact}, got rc={res.returncode} (err={res.stderr!r})",
        )
    else:
        expect(
            0 < res.returncode < 124,
            f"{context}: expected 0 < rc < 124, got rc={res.returncode} (err={res.stderr!r})",
        )


def decode_jwt(token: str) -> tuple[dict, dict]:
    """Decodes the JSON header and payload of a compact JWS without verifying signature."""
    parts = token.strip().split(".")
    expect(len(parts) == 3, f"expected 3-segment JWT, got {len(parts)} segments: {token!r}")
    header_raw = base64.urlsafe_b64decode(parts[0] + "=" * (-len(parts[0]) % 4))
    payload_raw = base64.urlsafe_b64decode(parts[1] + "=" * (-len(parts[1]) % 4))
    return json.loads(header_raw), json.loads(payload_raw)


class HarnessServer:
    """Manages a live `rk-apiserver` (`client_go_harness`) subprocess with
    real mTLS + ServiceAccount JWT authn, RBAC authz, and built-in admission enabled."""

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


class Runner:
    """Executes targeted auth/whoami/token/can-i/impersonation exit-criteria
    tests for one pinned kubectl slot."""

    def __init__(self, server: HarnessServer, slot: str, version: str, kubectl: Path, workdir: Path) -> None:
        self.server = server
        self.slot = slot
        self.version = version
        self.kubectl = kubectl
        self.slug = slot.replace(".", "-")
        self.ns = f"auth-{self.slug}"
        self.sa_user = f"system:serviceaccount:{self.ns}:reader"
        self.sa_uid = ""
        self.sa_token = ""
        self.sa_kubeconfig: Path | None = None
        self.workdir = workdir / f"kubectl-{slot}"
        self.workdir.mkdir(parents=True, exist_ok=True)
        self.shared_cache = self.workdir / "disco-cache"
        self.shared_cache.mkdir(parents=True, exist_ok=True)
        self.passed = 0
        self.failed = 0
        self.failures: list[str] = []

    def _env(self, kubeconfig: Path, extra_env: dict[str, str] | None = None) -> dict[str, str]:
        home = self.workdir / "home"
        home.mkdir(parents=True, exist_ok=True)
        tmp = self.workdir / "tmp"
        tmp.mkdir(parents=True, exist_ok=True)
        env = {
            "PATH": f"{self.kubectl.parent}:{os.environ.get('PATH', '/usr/bin:/bin')}",
            "HOME": str(home),
            "LANG": "C.UTF-8",
            "TMPDIR": str(tmp),
            "KUBECONFIG": str(kubeconfig),
        }
        if extra_env:
            env.update(extra_env)
        return env

    def run_kubectl(
        self,
        *args: str,
        stdin: str | dict | None = None,
        kubeconfig: Path | None = None,
        extra_env: dict[str, str] | None = None,
        timeout: float = 30,
    ) -> subprocess.CompletedProcess[str]:
        kc = kubeconfig or self.server.kubeconfig
        cmd = [
            str(self.kubectl),
            f"--kubeconfig={kc}",
            f"--cache-dir={self.shared_cache}",
            *args,
        ]
        if stdin is None:
            input_text = None
        elif isinstance(stdin, str):
            input_text = stdin
        else:
            input_text = json.dumps(stdin)
        rc, out, err = run_in_group(cmd, input_text, timeout, self._env(kc, extra_env), self.workdir)
        if rc is None:
            return subprocess.CompletedProcess(cmd, 124, out, err + f"\n<timed out after {timeout}s>")
        return subprocess.CompletedProcess(cmd, rc, out, err)

    def _make_token_kubeconfig(self, filename: str, token: str) -> Path:
        raw = self.run_kubectl("config", "view", "--raw", "--minify", "--flatten", "-o", "json")
        expect(raw.returncode == 0, f"config view failed: {raw.stderr}")
        cfg = json.loads(raw.stdout)
        cfg["users"] = [{"name": "sa-token-user", "user": {"token": token}}]
        cfg["contexts"][0]["context"]["user"] = "sa-token-user"
        out = self.workdir / filename
        out.write_text(json.dumps(cfg))
        out.chmod(0o600)
        return out

    def _expect_request(
        self,
        reqs: list[dict],
        *,
        method: str,
        path: str,
        statuses: tuple[int, ...],
        impersonate_user: str | None = None,
        impersonate_uid: str | None = None,
        impersonate_groups: list[str] | None = None,
        context: str = "",
    ) -> dict:
        matches = []
        for q in reqs:
            if q["method"] != method or urlsplit(q["target"]).path != path or q["status"] not in statuses:
                continue
            if impersonate_user is not None and q.get("impersonate_user", "") != impersonate_user:
                continue
            if impersonate_uid is not None and q.get("impersonate_uid", "") != impersonate_uid:
                continue
            if impersonate_groups is not None and list(q.get("impersonate_groups") or []) != impersonate_groups:
                continue
            matches.append(q)
        prefix = f"{context}: " if context else ""
        expect(
            bool(matches),
            f"{prefix}expected {method} {path} status in {statuses} "
            f"(imp_user={impersonate_user!r}, imp_uid={impersonate_uid!r}, imp_groups={impersonate_groups!r}), "
            f"got: {reqs}",
        )
        return matches[-1]

    def _setup_fixtures(self) -> None:
        r_ns = self.run_kubectl("create", "namespace", self.ns)
        expect(r_ns.returncode == 0, f"create namespace {self.ns} failed: {r_ns.stderr}")

        r_sa = self.run_kubectl("create", "serviceaccount", "reader", "-n", self.ns, "-o", "json")
        expect(r_sa.returncode == 0, f"create serviceaccount reader failed: {r_sa.stderr}")
        sa_doc = json.loads(r_sa.stdout)
        self.sa_uid = str(sa_doc["metadata"]["uid"])
        expect(bool(self.sa_uid), f"expected non-empty SA UID, got: {sa_doc}")

        role_doc = {
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "Role",
            "metadata": {"name": "cm-reader", "namespace": self.ns},
            "rules": [
                {"apiGroups": [""], "resources": ["configmaps"], "verbs": ["get", "list", "watch"]},
                {"apiGroups": [""], "resources": ["pods/status"], "verbs": ["get"]},
            ],
        }
        r_role = self.run_kubectl("create", "-n", self.ns, "-f", "-", stdin=role_doc)
        expect(r_role.returncode == 0, f"create role cm-reader failed: {r_role.stderr}")

        r_rb = self.run_kubectl(
            "create",
            "rolebinding",
            "reader-cm",
            "-n",
            self.ns,
            "--role=cm-reader",
            f"--serviceaccount={self.ns}:reader",
        )
        expect(r_rb.returncode == 0, f"create rolebinding reader-cm failed: {r_rb.stderr}")

        r_cm = self.run_kubectl("create", "configmap", "sample", "-n", self.ns, "--from-literal=hello=world")
        expect(r_cm.returncode == 0, f"create configmap sample failed: {r_cm.stderr}")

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

    def test_01_whoami_mtls_and_impersonation_wire(self) -> str:
        self._setup_fixtures()

        # 1. Admin mTLS client certificate whoami via SelfSubjectReview.
        self.server.clear_requests()
        r_admin = self.run_kubectl("auth", "whoami", "-o", "json")
        expect(r_admin.returncode == 0, f"whoami admin failed: {r_admin.stderr}")
        doc = json.loads(r_admin.stdout)
        expect(doc.get("apiVersion") == "authentication.k8s.io/v1", doc)
        expect(doc.get("kind") == "SelfSubjectReview", doc)
        ui = doc["status"]["userInfo"]
        expect(ui.get("username") == "rustkube-admin", ui)
        expect("system:masters" in ui.get("groups", []), ui)
        expect("system:authenticated" in ui.get("groups", []), ui)
        self._expect_request(
            self.server.get_requests(),
            method="POST",
            path="/apis/authentication.k8s.io/v1/selfsubjectreviews",
            statuses=(201,),
            context="whoami admin",
        )

        # 2. Impersonated custom user + groups + uid + user-extra via wire headers.
        self.server.clear_requests()
        r_imp = self.run_kubectl(
            "auth",
            "whoami",
            "--as=alice",
            "--as-group=devs",
            "--as-group=ops",
            "--as-uid=u-42",
            "--as-user-extra=team=core",
            "--as-user-extra=team=sec",
            "-o",
            "json",
        )
        expect(r_imp.returncode == 0, f"whoami impersonated failed: {r_imp.stderr}")
        imp_ui = json.loads(r_imp.stdout)["status"]["userInfo"]
        expect(imp_ui.get("username") == "alice", imp_ui)
        expect(imp_ui.get("uid") == "u-42", imp_ui)
        expect(imp_ui.get("groups") == ["devs", "ops", "system:authenticated"], imp_ui)
        expect(imp_ui.get("extra") == {"team": ["core", "sec"]}, imp_ui)
        self._expect_request(
            self.server.get_requests(),
            method="POST",
            path="/apis/authentication.k8s.io/v1/selfsubjectreviews",
            statuses=(201,),
            impersonate_user="alice",
            impersonate_uid="u-42",
            impersonate_groups=["devs", "ops"],
            context="whoami impersonated headers",
        )

        # 3. Impersonated ServiceAccount gets implicit serviceaccounts groups.
        r_sa = self.run_kubectl("auth", "whoami", f"--as={self.sa_user}", "-o", "json")
        expect(r_sa.returncode == 0, f"whoami as SA failed: {r_sa.stderr}")
        sa_ui = json.loads(r_sa.stdout)["status"]["userInfo"]
        expect(sa_ui.get("username") == self.sa_user, sa_ui)
        expect(
            sa_ui.get("groups")
            == ["system:serviceaccounts", f"system:serviceaccounts:{self.ns}", "system:authenticated"],
            sa_ui,
        )
        return "mTLS admin + impersonated user/groups/uid/extra + SA groups OK"

    def test_02_create_token_claims_bearer_authn_and_revocation(self) -> str:
        # 1. Default duration (3600s) token.
        self.server.clear_requests()
        r_def = self.run_kubectl("create", "token", "reader", "-n", self.ns)
        expect(r_def.returncode == 0, f"create token default failed: {r_def.stderr}")
        tok_def = r_def.stdout.strip()
        hdr_def, claims_def = decode_jwt(tok_def)
        expect(hdr_def.get("alg") == "ES256" and bool(hdr_def.get("kid")), hdr_def)
        expect(claims_def.get("sub") == self.sa_user, claims_def)
        expect(claims_def["exp"] - claims_def["iat"] == 3600, claims_def)
        expect("nbf" in claims_def, claims_def)
        k8s_def = claims_def.get("kubernetes.io", {})
        expect(k8s_def.get("namespace") == self.ns, claims_def)
        expect(k8s_def.get("serviceaccount", {}).get("name") == "reader", claims_def)
        expect(k8s_def.get("serviceaccount", {}).get("uid") == self.sa_uid, claims_def)
        self._expect_request(
            self.server.get_requests(),
            method="POST",
            path=f"/api/v1/namespaces/{self.ns}/serviceaccounts/reader/token",
            statuses=(201,),
            context="create token default",
        )
        self.sa_token = tok_def
        self.sa_kubeconfig = self._make_token_kubeconfig("sa-reader.kubeconfig", tok_def)

        # 2. Custom --duration=15m.
        r_dur = self.run_kubectl("create", "token", "reader", "-n", self.ns, "--duration=15m")
        expect(r_dur.returncode == 0, f"create token --duration=15m failed: {r_dur.stderr}")
        _, claims_dur = decode_jwt(r_dur.stdout.strip())
        expect(claims_dur["exp"] - claims_dur["iat"] == 900, claims_dur)

        # 3. Custom --audience + --duration=10m.
        r_aud = self.run_kubectl(
            "create", "token", "reader", "-n", self.ns, "--duration=10m", "--audience=custom-aud"
        )
        expect(r_aud.returncode == 0, f"create token --audience failed: {r_aud.stderr}")
        tok_aud = r_aud.stdout.strip()
        _, claims_aud = decode_jwt(tok_aud)
        expect(claims_aud.get("aud") == ["custom-aud"], claims_aud)
        expect(claims_aud["exp"] - claims_aud["iat"] == 600, claims_aud)

        # 4. Missing SA -> 404 NotFound.
        self.server.clear_requests()
        r_miss = self.run_kubectl("create", "token", "nonexistent-sa", "-n", self.ns)
        expect_denied_rc(r_miss, "create token for missing SA", exact=1)
        expect('serviceaccounts "nonexistent-sa" not found' in r_miss.stderr, r_miss.stderr)
        self._expect_request(
            self.server.get_requests(),
            method="POST",
            path=f"/api/v1/namespaces/{self.ns}/serviceaccounts/nonexistent-sa/token",
            statuses=(404,),
            context="create token missing SA",
        )

        # 5. Live bearer-token authentication via fresh kubeconfig: whoami + RBAC.
        r_who = self.run_kubectl("auth", "whoami", "-o", "json", kubeconfig=self.sa_kubeconfig)
        expect(r_who.returncode == 0, f"SA token whoami failed: {r_who.stderr}")
        sa_ui = json.loads(r_who.stdout)["status"]["userInfo"]
        expect(sa_ui.get("username") == self.sa_user, sa_ui)
        expect(sa_ui.get("uid") == self.sa_uid, sa_ui)
        expect(
            sa_ui.get("groups")
            == ["system:serviceaccounts", f"system:serviceaccounts:{self.ns}", "system:authenticated"],
            sa_ui,
        )

        r_get = self.run_kubectl("get", "configmap", "sample", "-n", self.ns, "-o", "name", kubeconfig=self.sa_kubeconfig)
        expect(r_get.returncode == 0 and r_get.stdout.strip() == "configmap/sample", f"out={r_get.stdout!r} err={r_get.stderr!r}")

        self.server.clear_requests()
        r_del = self.run_kubectl("delete", "configmap", "sample", "-n", self.ns, kubeconfig=self.sa_kubeconfig)
        expect_denied_rc(r_del, "SA token delete forbidden", exact=1)
        expect("Forbidden" in r_del.stderr, f"expected Forbidden on SA delete: {r_del.stderr!r}")
        self._expect_request(
            self.server.get_requests(),
            method="DELETE",
            path=f"/api/v1/namespaces/{self.ns}/configmaps/sample",
            statuses=(403,),
            context="SA token delete forbidden",
        )

        # 6. Wrong-audience token rejected with 401 Unauthorized.
        wrong_aud_kc = self._make_token_kubeconfig("sa-wrong-aud.kubeconfig", tok_aud)
        self.server.clear_requests()
        r_wa = self.run_kubectl("get", "configmaps", "-n", self.ns, kubeconfig=wrong_aud_kc)
        expect_denied_rc(r_wa, "wrong-audience token rejected", exact=1)
        expect("Unauthorized" in r_wa.stderr, f"expected 401 for wrong audience: {r_wa.stderr!r}")
        self._expect_request(
            self.server.get_requests(),
            method="GET",
            path=f"/api/v1/namespaces/{self.ns}/configmaps",
            statuses=(401,),
            context="wrong-audience token rejected",
        )

        # 7. Malformed bearer token rejected with 401 Unauthorized.
        r_bad = self.run_kubectl("get", "configmaps", "-n", self.ns, "--token=not-a-jwt", kubeconfig=self.sa_kubeconfig)
        expect_denied_rc(r_bad, "malformed bearer token rejected", exact=1)
        expect("Unauthorized" in r_bad.stderr, f"expected 401 for bad token: {r_bad.stderr!r}")

        # 8. Bound SA deletion revokes minted token immediately.
        expect(self.run_kubectl("create", "serviceaccount", "ephem", "-n", self.ns).returncode == 0, "create ephem SA")
        r_etok = self.run_kubectl("create", "token", "ephem", "-n", self.ns, "--duration=10m")
        expect(r_etok.returncode == 0, r_etok.stderr)
        ephem_kc = self._make_token_kubeconfig("sa-ephem.kubeconfig", r_etok.stdout.strip())
        r_ewho = self.run_kubectl("auth", "whoami", "-o", "json", kubeconfig=ephem_kc)
        expect(r_ewho.returncode == 0, f"ephem whoami before delete failed: {r_ewho.stderr}")
        expect(self.run_kubectl("delete", "serviceaccount", "ephem", "-n", self.ns).returncode == 0, "delete ephem SA")
        r_revoked = self.run_kubectl("auth", "whoami", "-o", "json", kubeconfig=ephem_kc)
        expect_denied_rc(r_revoked, "deleted SA token revoked", exact=1)
        expect(
            "Unauthorized" in r_revoked.stderr,
            f"deleted SA token was not revoked: rc={r_revoked.returncode} err={r_revoked.stderr!r}",
        )

        return "ES256 JWT (3600s/900s/600s + aud) + live bearer authn + 403/401 + SA-delete revocation OK"

    def test_03_auth_can_i_and_self_subject_rules_review(self) -> str:
        expect(self.sa_kubeconfig is not None, "sa_kubeconfig must be initialized by test_02")

        # 1. Admin can-i (namespaced + cluster-scoped wildcard).
        self.server.clear_requests()
        r_a1 = self.run_kubectl("auth", "can-i", "list", "configmaps", "-n", self.ns)
        expect(r_a1.returncode == 0 and r_a1.stdout.strip() == "yes", f"rc={r_a1.returncode} out={r_a1.stdout!r}")
        r_a2 = self.run_kubectl("auth", "can-i", "*", "*", "--all-namespaces")
        expect(r_a2.returncode == 0 and r_a2.stdout.strip() == "yes", f"rc={r_a2.returncode} out={r_a2.stdout!r}")
        self._expect_request(
            self.server.get_requests(),
            method="POST",
            path="/apis/authorization.k8s.io/v1/selfsubjectaccessreviews",
            statuses=(201,),
            context="can-i SSAR",
        )

        # 2. SA via bearer token: allowed / denied, subresource, non-resource URL, cluster-scoped, quiet.
        cases_allow = [
            ("list", "configmaps", "-n", self.ns),
            ("get", "configmaps/sample", "-n", self.ns),
            ("get", "pods", "--subresource=status", "-n", self.ns),
            ("get", "/healthz"),
        ]
        for args in cases_allow:
            r = self.run_kubectl("auth", "can-i", *args, kubeconfig=self.sa_kubeconfig)
            expect(r.returncode == 0 and r.stdout.strip() == "yes", f"expected yes for {args}: rc={r.returncode} out={r.stdout!r} err={r.stderr!r}")

        cases_deny = [
            ("delete", "configmaps", "-n", self.ns),
            ("list", "secrets", "-n", self.ns),
            ("create", "pods", "--subresource=exec", "-n", self.ns),
            ("list", "nodes"),
            ("list", "configmaps", "-n", "kube-system"),
            ("get", "/not-allowed-path"),
        ]
        for args in cases_deny:
            r = self.run_kubectl("auth", "can-i", *args, kubeconfig=self.sa_kubeconfig)
            expect(r.returncode == 1 and r.stdout.strip() == "no", f"expected no (rc=1) for {args}: rc={r.returncode} out={r.stdout!r} err={r.stderr!r}")

        r_quiet = self.run_kubectl("auth", "can-i", "delete", "configmaps", "-n", self.ns, "--quiet", kubeconfig=self.sa_kubeconfig)
        expect(r_quiet.returncode == 1 and r_quiet.stdout == "", f"quiet deny failed: rc={r_quiet.returncode} out={r_quiet.stdout!r}")

        # 3. `kubectl auth can-i --list` via SelfSubjectRulesReview (both SA and admin).
        self.server.clear_requests()
        r_sa_list = self.run_kubectl("auth", "can-i", "--list", "-n", self.ns, kubeconfig=self.sa_kubeconfig)
        expect(r_sa_list.returncode == 0, f"SA can-i --list failed: {r_sa_list.stderr}")
        expect("configmaps" in r_sa_list.stdout and "[get list watch]" in r_sa_list.stdout, r_sa_list.stdout)
        expect("pods/status" in r_sa_list.stdout, r_sa_list.stdout)
        expect("selfsubjectreviews.authentication.k8s.io" in r_sa_list.stdout, r_sa_list.stdout)
        expect("selfsubjectaccessreviews.authorization.k8s.io" in r_sa_list.stdout, r_sa_list.stdout)
        expect("selfsubjectrulesreviews.authorization.k8s.io" in r_sa_list.stdout, r_sa_list.stdout)
        self._expect_request(
            self.server.get_requests(),
            method="POST",
            path="/apis/authorization.k8s.io/v1/selfsubjectrulesreviews",
            statuses=(201,),
            context="can-i --list SSRR",
        )

        r_adm_list = self.run_kubectl("auth", "can-i", "--list", "-n", self.ns)
        expect(r_adm_list.returncode == 0 and "*.*" in r_adm_list.stdout, r_adm_list.stdout)

        # 4. Direct SelfSubjectRulesReview JSON payload check.
        #    Pass `--validate=false` because kubectl 1.36/1.37 falls back to
        #    listing CRDs for POST-only review kinds, which an unprivileged SA
        #    is correctly forbidden (403) from doing.
        ssrr_req = {
            "apiVersion": "authorization.k8s.io/v1",
            "kind": "SelfSubjectRulesReview",
            "spec": {"namespace": self.ns},
        }
        r_ssrr = self.run_kubectl(
            "create", "--validate=false", "-f", "-", "-o", "json", stdin=ssrr_req, kubeconfig=self.sa_kubeconfig
        )
        expect(r_ssrr.returncode == 0, f"direct SSRR failed: {r_ssrr.stderr}")
        ssrr = json.loads(r_ssrr.stdout)
        expect(ssrr["status"].get("incomplete") is False, ssrr)
        cm_rules = [
            rule
            for rule in ssrr["status"].get("resourceRules", [])
            if "configmaps" in (rule.get("resources") or [])
        ]
        expect(
            any(sorted(rule.get("verbs") or []) == ["get", "list", "watch"] for rule in cm_rules),
            f"missing configmaps rule in SSRR: {ssrr['status']}",
        )
        expect(bool(ssrr["status"].get("nonResourceRules")), ssrr["status"])

        return "can-i (resource/subresource/non-resource/cluster/ns/quiet) + can-i --list (SSRR) OK"

    def test_04_impersonation_rbac_and_denial_enforcement(self) -> str:
        expect(self.sa_kubeconfig is not None, "sa_kubeconfig must be initialized by test_02")

        # 1. Authorized impersonator (admin) obeys impersonated SA RBAC.
        r_ok = self.run_kubectl("get", "configmap", "sample", "-n", self.ns, f"--as={self.sa_user}", "-o", "name")
        expect(r_ok.returncode == 0 and r_ok.stdout.strip() == "configmap/sample", f"out={r_ok.stdout!r} err={r_ok.stderr!r}")

        r_no = self.run_kubectl("delete", "configmap", "sample", "-n", self.ns, f"--as={self.sa_user}")
        expect_denied_rc(r_no, "impersonated SA delete forbidden", exact=1)
        expect("Forbidden" in r_no.stderr and self.sa_user in r_no.stderr, r_no.stderr)

        # 2. Custom user without binding is denied; adding --as-group=system:masters succeeds.
        self.server.clear_requests()
        r_nob = self.run_kubectl("get", "configmaps", "-n", self.ns, "--as=unpriv-bob")
        expect_denied_rc(r_nob, "impersonated unpriv-bob denied", exact=1)
        expect('User "unpriv-bob" cannot list resource "configmaps"' in r_nob.stderr, r_nob.stderr)
        self._expect_request(
            self.server.get_requests(),
            method="GET",
            path=f"/api/v1/namespaces/{self.ns}/configmaps",
            statuses=(403,),
            impersonate_user="unpriv-bob",
            context="impersonated unpriv-bob denied",
        )

        self.server.clear_requests()
        r_mas = self.run_kubectl(
            "get", "configmap", "sample", "-n", self.ns, "--as=unpriv-bob", "--as-group=system:masters", "-o", "name"
        )
        expect(r_mas.returncode == 0 and r_mas.stdout.strip() == "configmap/sample", f"out={r_mas.stdout!r} err={r_mas.stderr!r}")
        self._expect_request(
            self.server.get_requests(),
            method="GET",
            path=f"/api/v1/namespaces/{self.ns}/configmaps/sample",
            statuses=(200,),
            impersonate_user="unpriv-bob",
            impersonate_groups=["system:masters"],
            context="impersonated masters allowed",
        )

        # 3. Dynamic group RoleBinding immediately authorizes --as + --as-group + --as-uid.
        r_gb = self.run_kubectl(
            "create", "rolebinding", "custom-viewers-rb", "-n", self.ns, "--role=cm-reader", "--group=custom-viewers"
        )
        expect(r_gb.returncode == 0, f"create group rolebinding failed: {r_gb.stderr}")
        self.server.clear_requests()
        r_grp_ok = self.run_kubectl(
            "get",
            "configmap",
            "sample",
            "-n",
            self.ns,
            "--as=carol",
            "--as-group=custom-viewers",
            "--as-uid=carol-99",
            "-o",
            "name",
        )
        expect(r_grp_ok.returncode == 0 and r_grp_ok.stdout.strip() == "configmap/sample", r_grp_ok.stderr)
        self._expect_request(
            self.server.get_requests(),
            method="GET",
            path=f"/api/v1/namespaces/{self.ns}/configmaps/sample",
            statuses=(200,),
            impersonate_user="carol",
            impersonate_uid="carol-99",
            impersonate_groups=["custom-viewers"],
            context="group impersonation allowed",
        )
        r_grp_no = self.run_kubectl("get", "configmap", "sample", "-n", self.ns, "--as=carol")
        expect_denied_rc(r_grp_no, "carol without group denied", exact=1)
        expect("Forbidden" in r_grp_no.stderr, r_grp_no.stderr)

        # 4. Unauthorized SA bearer token attempting impersonation -> HTTP 403 Forbidden.
        unauth_cases = [
            ("--as=system:admin",),
            ("--as=rustkube-admin", "--as-group=system:masters"),
        ]
        for imp_flags in unauth_cases:
            self.server.clear_requests()
            r_den = self.run_kubectl("get", "configmaps", "-n", self.ns, *imp_flags, kubeconfig=self.sa_kubeconfig)
            expect_denied_rc(r_den, f"SA impersonation denied {imp_flags}", exact=1)
            expect(
                "Forbidden" in r_den.stderr and "impersonate" in r_den.stderr.lower(),
                f"SA impersonation {imp_flags} not rejected with 403: rc={r_den.returncode} err={r_den.stderr!r}",
            )
            self._expect_request(
                self.server.get_requests(),
                method="GET",
                path=f"/api/v1/namespaces/{self.ns}/configmaps",
                statuses=(403,),
                context=f"SA impersonation denied {imp_flags}",
            )

        # 5. Isolated attribute impersonation denial matrix: grant a dedicated
        #    ServiceAccount permission to impersonate ONLY `target-user`, verify
        #    `--as=target-user` succeeds, then prove each unauthorized attribute
        #    (`--as-group`, `--as-uid`, `--as-user-extra`) is individually denied
        #    with 403 Forbidden rather than failing earlier on the user check.
        imp_sa = "user-impersonator"
        target_user = "target-user"
        cr_name = f"impersonate-target-{self.slug}"
        expect(
            self.run_kubectl("create", "serviceaccount", imp_sa, "-n", self.ns).returncode == 0,
            f"create serviceaccount {imp_sa}",
        )
        r_imp_tok = self.run_kubectl("create", "token", imp_sa, "-n", self.ns, "--duration=10m")
        expect(r_imp_tok.returncode == 0, f"create token {imp_sa}: {r_imp_tok.stderr}")
        imp_kc = self._make_token_kubeconfig("sa-user-impersonator.kubeconfig", r_imp_tok.stdout.strip())

        cr_doc = {
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "ClusterRole",
            "metadata": {"name": cr_name},
            "rules": [
                {
                    "apiGroups": [""],
                    "resources": ["users"],
                    "resourceNames": [target_user],
                    "verbs": ["impersonate"],
                }
            ],
        }
        r_cr = self.run_kubectl("create", "-f", "-", stdin=cr_doc)
        expect(r_cr.returncode == 0, f"create ClusterRole {cr_name}: {r_cr.stderr}")
        r_crb = self.run_kubectl(
            "create",
            "clusterrolebinding",
            cr_name,
            f"--clusterrole={cr_name}",
            f"--serviceaccount={self.ns}:{imp_sa}",
        )
        expect(r_crb.returncode == 0, f"create ClusterRoleBinding {cr_name}: {r_crb.stderr}")
        r_target_rb = self.run_kubectl(
            "create",
            "rolebinding",
            "target-user-cm",
            "-n",
            self.ns,
            "--role=cm-reader",
            f"--user={target_user}",
        )
        expect(r_target_rb.returncode == 0, f"create target-user rolebinding: {r_target_rb.stderr}")

        # Positive baseline: `--as=target-user` alone SUCCEEDS.
        self.server.clear_requests()
        r_target_ok = self.run_kubectl(
            "get", "configmap", "sample", "-n", self.ns, f"--as={target_user}", "-o", "name", kubeconfig=imp_kc
        )
        expect(
            r_target_ok.returncode == 0 and r_target_ok.stdout.strip() == "configmap/sample",
            f"expected --as={target_user} to succeed: rc={r_target_ok.returncode} out={r_target_ok.stdout!r} err={r_target_ok.stderr!r}",
        )
        self._expect_request(
            self.server.get_requests(),
            method="GET",
            path=f"/api/v1/namespaces/{self.ns}/configmaps/sample",
            statuses=(200,),
            impersonate_user=target_user,
            context="scoped impersonator --as=target-user allowed",
        )

        # Scoping check: another user is denied.
        r_other = self.run_kubectl(
            "get", "configmaps", "-n", self.ns, "--as=other-user", kubeconfig=imp_kc
        )
        expect_denied_rc(r_other, "scoped impersonator --as=other-user denied", exact=1)
        expect("Forbidden" in r_other.stderr and "impersonate" in r_other.stderr.lower(), r_other.stderr)

        # Isolated unauthorized attribute checks on top of allowed `--as=target-user`:
        isolated_attr_cases = [
            ((f"--as={target_user}", "--as-group=system:masters"), "groups"),
            ((f"--as={target_user}", "--as-uid=forged-uid"), "uids"),
            ((f"--as={target_user}", "--as-user-extra=role=root"), "userextras"),
        ]
        for imp_flags, expected_resource in isolated_attr_cases:
            self.server.clear_requests()
            r_attr = self.run_kubectl(
                "get", "configmaps", "-n", self.ns, *imp_flags, kubeconfig=imp_kc
            )
            expect_denied_rc(r_attr, f"isolated impersonation {expected_resource} denied", exact=1)
            expect(
                "Forbidden" in r_attr.stderr
                and "impersonate" in r_attr.stderr.lower()
                and expected_resource in r_attr.stderr.lower(),
                f"expected 403 citing {expected_resource} for {imp_flags}: rc={r_attr.returncode} err={r_attr.stderr!r}",
            )
            self._expect_request(
                self.server.get_requests(),
                method="GET",
                path=f"/api/v1/namespaces/{self.ns}/configmaps",
                statuses=(403,),
                impersonate_user=target_user,
                context=f"isolated impersonation {expected_resource} denied",
            )

        # 6. Unauthorized mTLS non-admin user (`readonly_kubeconfig`) attempting --as -> HTTP 403.
        self.server.clear_requests()
        r_ro_imp = self.run_kubectl(
            "get", "configmaps", "-n", self.ns, "--as=rustkube-admin", kubeconfig=self.server.readonly_kubeconfig
        )
        expect_denied_rc(r_ro_imp, "readonly mTLS impersonation denied", exact=1)
        expect(
            "Forbidden" in r_ro_imp.stderr and "impersonate" in r_ro_imp.stderr.lower(),
            f"readonly mTLS user impersonation not rejected: {r_ro_imp.stderr!r}",
        )
        self._expect_request(
            self.server.get_requests(),
            method="GET",
            path=f"/api/v1/namespaces/{self.ns}/configmaps",
            statuses=(403,),
            impersonate_user="rustkube-admin",
            context="readonly mTLS impersonation denied",
        )

        return "authorized impersonation RBAC + isolated group/uid/extra & SA/mTLS denials -> 403 OK"

    def test_05_token_review_sar_and_lsar(self) -> str:
        expect(bool(self.sa_token), "sa_token must be initialized by test_02")

        # 1. TokenReview (valid + invalid).
        tr_ok = {
            "apiVersion": "authentication.k8s.io/v1",
            "kind": "TokenReview",
            "spec": {"token": self.sa_token},
        }
        r_tr = self.run_kubectl("create", "-f", "-", "-o", "json", stdin=tr_ok)
        expect(r_tr.returncode == 0, f"TokenReview valid failed: {r_tr.stderr}")
        tr_out = json.loads(r_tr.stdout)
        expect(tr_out["status"].get("authenticated") is True, tr_out)
        expect(tr_out["status"]["user"].get("username") == self.sa_user, tr_out)

        tr_bad = {
            "apiVersion": "authentication.k8s.io/v1",
            "kind": "TokenReview",
            "spec": {"token": "invalid.token.value"},
        }
        r_trb = self.run_kubectl("create", "-f", "-", "-o", "json", stdin=tr_bad)
        expect(r_trb.returncode == 0, f"TokenReview invalid failed: {r_trb.stderr}")
        trb_out = json.loads(r_trb.stdout)
        expect(not trb_out["status"].get("authenticated", False), trb_out)
        expect(bool(trb_out["status"].get("error")), trb_out)

        # 2. SubjectAccessReview (allowed + denied).
        for verb, want in (("list", True), ("delete", False)):
            sar = {
                "apiVersion": "authorization.k8s.io/v1",
                "kind": "SubjectAccessReview",
                "spec": {
                    "user": self.sa_user,
                    "groups": ["system:serviceaccounts", f"system:serviceaccounts:{self.ns}", "system:authenticated"],
                    "resourceAttributes": {"namespace": self.ns, "verb": verb, "resource": "configmaps"},
                },
            }
            r_sar = self.run_kubectl("create", "-f", "-", "-o", "json", stdin=sar)
            expect(r_sar.returncode == 0, f"SAR {verb} failed: {r_sar.stderr}")
            got = json.loads(r_sar.stdout)["status"].get("allowed")
            expect(got is want, f"SAR {verb}: expected allowed={want}, got {r_sar.stdout}")

        # 3. LocalSubjectAccessReview (namespaced allowed + denied).
        for verb, res, want in (("get", "configmaps", True), ("list", "secrets", False)):
            lsar = {
                "apiVersion": "authorization.k8s.io/v1",
                "kind": "LocalSubjectAccessReview",
                "metadata": {"namespace": self.ns},
                "spec": {
                    "user": self.sa_user,
                    "resourceAttributes": {"namespace": self.ns, "verb": verb, "resource": res},
                },
            }
            r_lsar = self.run_kubectl("create", "-n", self.ns, "-f", "-", "-o", "json", stdin=lsar)
            expect(r_lsar.returncode == 0, f"LSAR {verb} {res} failed: {r_lsar.stderr}")
            got = json.loads(r_lsar.stdout)["status"].get("allowed")
            expect(got is want, f"LSAR {verb} {res}: expected allowed={want}, got {r_lsar.stdout}")

        return "TokenReview (valid/invalid) + SubjectAccessReview + LocalSubjectAccessReview OK"

    def run_all(self) -> bool:
        tests = [
            ("whoami-mtls-and-impersonation-wire", self.test_01_whoami_mtls_and_impersonation_wire),
            ("create-token-claims-bearer-authn-and-revocation", self.test_02_create_token_claims_bearer_authn_and_revocation),
            ("auth-can-i-and-self-subject-rules-review", self.test_03_auth_can_i_and_self_subject_rules_review),
            ("impersonation-rbac-and-denial-enforcement", self.test_04_impersonation_rbac_and_denial_enforcement),
            ("token-review-sar-and-lsar", self.test_05_token_review_sar_and_lsar),
        ]
        for name, fn in tests:
            self.check(name, fn)
        return self.failed == 0


def _slot_minor(slot: str) -> int:
    return int(slot.split(".")[1])


def run_registered_auth_group(
    server: HarnessServer,
    slots: list[str],
    bins: dict[str, tuple[str, Path]],
    versions: dict,
    workdir: Path,
    guard: SignalGuard,
    *,
    verbose: bool = False,
) -> tuple[int, int, list[str]]:
    """Execute the repository's registered `auth` capability group from
    `tools/kubectl-skew-harness` (`--profile apiserver`) against the live
    `HarnessServer` for every selected kubectl slot."""
    group = GROUPS["auth"]
    all_steps = group.build()
    all_ids = [s.id for s in all_steps]
    expect(
        len(all_ids) == len(frozenset(all_ids)),
        f"GROUPS['auth'] has duplicate step IDs: {len(all_ids)} vs {len(frozenset(all_ids))}",
    )

    skew_work = workdir / "skew-auth-work"
    skew_out = workdir / "skew-auth-out"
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
        f"==> [test-kubectl-auth] running registered skew-harness group '{group.name}' "
        f"(--profile apiserver; {len(all_steps)} total steps in group)",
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
        failures.append(f"skew-auth: expected {len(slots)} slot results, got {len(results)}")

    seen_clients: set[str] = set()
    for row in results:
        client_id = row["client"]
        seen_clients.add(client_id)
        ver = row["version"]
        slot = client_id.removeprefix("kubectl-")
        minor = _slot_minor(slot)
        expected_skip_ids = frozenset(
            s.id
            for s in all_steps
            if (s.min_minor is not None and minor < s.min_minor)
            or (s.max_minor is not None and minor > s.max_minor)
        )
        expected_pass_ids = frozenset(all_ids) - expected_skip_ids

        passed += int(row["pass"])
        skipped = int(row.get("skip", 0))
        transcript_path = skew_out / group.name / f"{client_id}.json"
        step_failures = 0
        passed_ids: set[str] = set()
        failed_ids: set[str] = set()
        skipped_ids: set[str] = set()
        if not transcript_path.is_file():
            step_failures += 1
            failures.append(f"{client_id} ({ver}) skew-auth missing transcript: {transcript_path}")
        else:
            transcript = json.loads(transcript_path.read_text())
            if transcript.get("error"):
                step_failures += 1
                failures.append(f"{client_id} ({ver}) skew-auth prepare: {transcript['error']}")
            for step in transcript.get("steps", []):
                step_id = str(step.get("id", ""))
                status = step.get("status")
                if status == "pass":
                    if step_id in passed_ids:
                        step_failures += 1
                        failures.append(f"{client_id} ({ver}) skew-auth/{step_id}: duplicate passing step")
                    if step_id == "can-i-list-json" and step.get("rc") != 1:
                        step_failures += 1
                        failures.append(
                            f"{client_id} ({ver}) skew-auth/{step_id}: expected rc=1, got rc={step.get('rc')!r}"
                        )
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
                    failures.append(f"{client_id} ({ver}) skew-auth/{step_id}: {detail}")
                elif status == "skip":
                    skipped_ids.add(step_id)
                    if step_id not in expected_skip_ids:
                        step_failures += 1
                        reason = str(step.get("reason") or step.get("skip_reason") or "").strip()
                        suffix = f" ({reason})" if reason else ""
                        failures.append(f"{client_id} ({ver}) skew-auth/{step_id}: unexpectedly skipped{suffix}")
                else:
                    step_failures += 1
                    failures.append(f"{client_id} ({ver}) skew-auth/{step_id}: unexpected status {status!r}")
            unaccounted_missing = sorted(expected_pass_ids - passed_ids - failed_ids - skipped_ids)
            if unaccounted_missing:
                step_failures += len(unaccounted_missing)
                failures.append(f"{client_id} ({ver}) skew-auth missing expected step(s): {unaccounted_missing}")
            unexpected_passed = sorted(passed_ids - expected_pass_ids)
            if unexpected_passed:
                step_failures += len(unexpected_passed)
                failures.append(f"{client_id} ({ver}) skew-auth unexpected passing step(s): {unexpected_passed}")
            missing_expected_skips = sorted(expected_skip_ids - skipped_ids)
            if missing_expected_skips:
                step_failures += len(missing_expected_skips)
                failures.append(f"{client_id} ({ver}) skew-auth expected version-gated skip(s) missing: {missing_expected_skips}")
        if row.get("cleanup_errors"):
            for ce in row["cleanup_errors"]:
                step_failures += 1
                failures.append(f"{client_id} ({ver}) skew-auth cleanup: {ce}")
        if skipped != len(expected_skip_ids):
            step_failures += 1
            failures.append(
                f"{client_id} ({ver}) skew-auth skip count mismatch: got {skipped}, expected {len(expected_skip_ids)}"
            )
        if (
            row["status"] != "PASS"
            or int(row["pass"]) != len(expected_pass_ids)
            or passed_ids != expected_pass_ids
            or skipped_ids != expected_skip_ids
        ):
            if step_failures == 0:
                step_failures = max(1, int(row["fail"]))
                failures.append(
                    f"{client_id} ({ver}) skew-auth status={row['status']} "
                    f"(pass={row['pass']}/{len(expected_pass_ids)}, fail={row['fail']}, skip={skipped}/{len(expected_skip_ids)})"
                )
        failed += step_failures

    expected_clients = {f"kubectl-{s}" for s in slots}
    if seen_clients != expected_clients:
        failed += 1
        failures.append(
            f"skew-auth client set mismatch: expected={sorted(expected_clients)} got={sorted(seen_clients)}"
        )

    if summary["overall"] != "PASS" and failed == 0:
        failed += 1
        failures.append(f"skew-auth overall status={summary['overall']}")

    return passed, failed, failures


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="RustKube Phase-1 test-kubectl-auth gate")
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
            with tempfile.TemporaryDirectory(prefix="rk-kubectl-auth-") as td:
                workdir = Path(td)
                with HarnessServer(Path(args.harness_bin), workdir, guard=guard) as server:
                    print(
                        f"==> [test-kubectl-auth] live rk-apiserver (RBAC + SA JWT + auth APIs + admission) ready at {server.url}",
                        flush=True,
                    )
                    for slot in slots:
                        ver, kbin = bins[slot]
                        print(f"==> [test-kubectl-auth] testing kubectl {slot} ({ver})", flush=True)
                        runner = Runner(server, slot, ver, kbin, workdir)
                        runner.run_all()
                        total_pass += runner.passed
                        total_fail += runner.failed
                        all_failures.extend(runner.failures)

                    skew_pass, skew_fail, skew_failures = run_registered_auth_group(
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
                f"test-kubectl-auth: interrupted by {signal.Signals(exc.signum).name}; "
                "harness process group cleaned up",
                file=sys.stderr,
                flush=True,
            )
            return exc.exit_code

    elapsed = round(time.monotonic() - t0, 2)
    tested = ", ".join(f"{s}={bins[s][0]}" for s in slots)
    print(f"==> [test-kubectl-auth] summary: {total_pass} passed, {total_fail} failed ({elapsed}s) [{tested}]")
    if all_failures:
        print("FAILURES:", file=sys.stderr)
        for f in all_failures:
            print("  -", f, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
