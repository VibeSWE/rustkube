#!/usr/bin/env python3
"""Phase-3 node `rk-admission-psa-quota` release gate.

Drives the shipped release `rustkube-server-single` binary (`server
--single-node --fake-runtime`, built-in admission chain, in-process
controllers) with the real, sha256-pinned upstream `kubectl v1.37.3` and
proves the three built-in admission plugins end to end:

  1. Discovery: `kubectl version` / `kubectl api-resources` against the
     release server (`resourcequotas`, `limitranges`, `namespaces`, `pods`).
  2. PodSecurity (`pod-security.kubernetes.io/*` namespace labels):
     - `enforce=restricted` (`latest`): a non-compliant Pod is rejected
       with `403 Forbidden` and the upstream `violates PodSecurity
       "restricted:latest": …` message (also with `--dry-run=server`); a
       compliant Pod is admitted without warnings.
     - `enforce=baseline` + `enforce-version=v1.37`: a privileged
       host-network Pod is rejected (`403`, `"baseline:v1.37"`).
     - `warn=restricted`: a baseline-compliant Pod is admitted and kubectl
       prints the `Warning: would violate PodSecurity …` (`299`) header.
     - Pod-template controllers (Deployment) only warn, never deny.
     - Namespace labels: an invalid level is `422 Invalid`; tightening
       `enforce` over existing violating Pods warns.
  3. ResourceQuota: `pods` count, `requests.cpu` and `requests.memory`
     enforcement (`403 exceeded quota: …`), `failed quota: … must specify`,
     `status.hard` / `status.used` kept exact (also via `kubectl describe`)
     and usage released when Pods are deleted.
  4. LimitRanger: `default` / `defaultRequest` injection (resources and the
     `kubernetes.io/limit-ranger` annotation) and `max` rejection (`403`).

Every verdict uses `expect()` (never `assert`), so the gate is also run as
`PYTHONOPTIMIZE=1 tools/admission-psa-quota/run.sh`. `--self-test` checks
the pure helpers offline (no server, no kubectl).
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
SKEW_DIR = REPO_ROOT / "tools" / "kubectl-skew-harness"
GATE = "admission-psa-quota"
KUBECTL_SLOT = "1.37"
KUBECTL_VERSION = "v1.37.3"
NODE_NAME = "rk-psa-quota-node"
DEFAULT_STARTUP_TIMEOUT_S = 90.0

LEVEL = "pod-security.kubernetes.io/enforce"
LEVEL_VERSION = "pod-security.kubernetes.io/enforce-version"
WARN = "pod-security.kubernetes.io/warn"
WARN_VERSION = "pod-security.kubernetes.io/warn-version"
LIMIT_RANGER_ANNOTATION = "kubernetes.io/limit-ranger"

# The upstream `restricted` violations of a Pod with one container `c` and
# no security context (check order of `policy/check_*.go`).
RESTRICTED_VIOLATIONS = (
    'allowPrivilegeEscalation != false (container "c" must set securityContext.allowPrivilegeEscalation=false), '
    'unrestricted capabilities (container "c" must set securityContext.capabilities.drop=["ALL"]), '
    'runAsNonRoot != true (pod or container "c" must set securityContext.runAsNonRoot=true), '
    'seccompProfile (pod or container "c" must set securityContext.seccompProfile.type to "RuntimeDefault" or "Localhost")'
)
RESTRICTED_SHORT = "allowPrivilegeEscalation != false, unrestricted capabilities, runAsNonRoot != true, seccompProfile"


class GateFailure(Exception):
    """Explicit gate failure (never elided by `PYTHONOPTIMIZE=1`)."""


def expect(cond: object, msg: object = "check failed") -> None:
    if not cond:
        raise GateFailure(str(msg))


def log(msg: str) -> None:
    print(f"[{GATE}] {msg}", flush=True)


# ---------------------------------------------------------------------------
# Pure helpers (covered by --self-test)
# ---------------------------------------------------------------------------


def warnings_of(stderr: str) -> list[str]:
    """The `Warning: <text>` lines kubectl printed for `299` warning headers."""
    return [line[len("Warning: "):] for line in stderr.splitlines() if line.startswith("Warning: ")]


def server_error(stderr: str) -> tuple[str, str] | None:
    """`(reason, message)` of kubectl's `Error from server (Reason): …` line."""
    for line in stderr.splitlines():
        m = re.match(r"^Error from server \(([A-Za-z]+)\): (.*)$", line)
        if m:
            msg = m.group(2)
            # `kubectl create -f` prefixes the object source.
            msg = re.sub(r'^error when (?:creating|applying patch|patching|replacing) "[^"]*": ', "", msg)
            return m.group(1), msg
    return None


def response_codes(stderr: str) -> list[int]:
    """HTTP status codes of the `-v=6` / `-v=8` round-tripper `Response` lines."""
    return [int(c) for c in re.findall(r'"Response" (?:verb="[A-Z]+" url="[^"]*" )?status="(\d{3}) ', stderr)]


def response_bodies(stderr: str) -> list[dict]:
    """The JSON `Response Body` blocks kubectl logs at `-v=8`."""
    out = []
    lines = stderr.splitlines()
    for i, line in enumerate(lines):
        if line.endswith('"Response Body" body=<') and i + 1 < len(lines):
            try:
                out.append(json.loads(lines[i + 1].strip()))
            except ValueError:
                pass
    return out


def forbidden_pod(name: str, detail: str) -> str:
    return f'pods "{name}" is forbidden: {detail}'


def psa_denial(name: str, lv: str, violations: str) -> str:
    return forbidden_pod(name, f'violates PodSecurity "{lv}": {violations}')


def exceeded(name: str, quota: str, requested: str, used: str, limited: str) -> str:
    return forbidden_pod(
        name, f"exceeded quota: {quota}, requested: {requested}, used: {used}, limited: {limited}"
    )


def pod(name: str, *, resources: dict | None = None, security: dict | None = None,
        pod_security: dict | None = None, host_network: bool = False) -> dict:
    c: dict = {"name": "c", "image": "registry.k8s.io/pause:3.10"}
    if resources is not None:
        c["resources"] = resources
    if security is not None:
        c["securityContext"] = security
    spec: dict = {"containers": [c], "automountServiceAccountToken": False}
    if pod_security is not None:
        spec["securityContext"] = pod_security
    if host_network:
        spec["hostNetwork"] = True
    return {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": name}, "spec": spec}


def restricted_pod(name: str) -> dict:
    return pod(
        name,
        security={"allowPrivilegeEscalation": False, "capabilities": {"drop": ["ALL"]}},
        pod_security={"runAsNonRoot": True, "runAsUser": 65532, "seccompProfile": {"type": "RuntimeDefault"}},
    )


def namespace(name: str, labels: dict[str, str]) -> dict:
    return {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": name, "labels": labels}}


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def prepare_run_dir(work_dir: str | None) -> tuple[Path, Path | None]:
    """Create a private child directory for this run without symlink escape.

    Returns `(run_dir, parent_root)`. When `--work-dir` is given, `run_dir` is a
    freshly created private (`0700`) child inside the validated `--work-dir`, so
    cleanup removes ONLY `run_dir` and never touches pre-existing files in
    `--work-dir`.
    """
    if not work_dir:
        run_dir = Path(tempfile.mkdtemp(prefix="rk-psa-quota-"))
        expect(not run_dir.is_symlink() and run_dir.is_dir(), f"invalid temp dir: {run_dir}")
        return run_dir, None

    raw = Path(work_dir)
    # Reject a symlink at `--work-dir` itself (even if dangling).
    expect(not raw.is_symlink(), f"--work-dir must not be a symlink: {work_dir}")
    # Also ensure no existing ancestor component we traverse differs via symlink
    # only for non-system paths? No: validate the final target and ensure the
    # created child lives strictly inside the resolved parent with no symlinks.
    if raw.exists():
        expect(raw.is_dir(), f"--work-dir is not a directory: {work_dir}")
    raw.mkdir(parents=True, exist_ok=True)
    expect(not raw.is_symlink() and raw.is_dir(), f"--work-dir must be a real directory: {work_dir}")
    parent = raw.resolve(strict=True)
    child = Path(tempfile.mkdtemp(prefix="run-", dir=str(parent)))
    expect(not child.is_symlink() and child.is_dir(), f"invalid run child dir: {child}")
    child_resolved = child.resolve(strict=True)
    expect(
        child_resolved.parent == parent and child_resolved != parent,
        f"run dir escaped work-dir: {child_resolved} not directly under {parent}",
    )
    return child_resolved, parent


def cleanup_run_dir(run_dir: Path, parent_root: Path | None = None) -> None:
    """Remove only the private run directory created by `prepare_run_dir`."""
    if not run_dir.exists() and not run_dir.is_symlink():
        return
    expect(not run_dir.is_symlink(), f"refusing to delete symlink run dir: {run_dir}")
    resolved = run_dir.resolve(strict=True)
    if parent_root is not None:
        parent_resolved = parent_root.resolve(strict=True)
        expect(
            resolved.parent == parent_resolved and resolved != parent_resolved,
            f"refusing to delete {resolved}: outside {parent_resolved}",
        )
    shutil.rmtree(resolved)


def self_test() -> int:
    """Offline checks of the helpers and of `expect` under `-O`."""
    failed = False
    try:
        expect(False, "boom")
        failed = True
    except GateFailure as e:
        expect(str(e) == "boom", e)
    expect(not failed, "expect() must raise even under PYTHONOPTIMIZE")
    err = (
        "I1205 10:00:00.000000 1 round_trippers.go:632] \"Response\" verb=\"POST\" "
        "url=\"https://127.0.0.1:6443/api/v1/namespaces/r/pods?fieldManager=kubectl-create\" "
        "status=\"403 Forbidden\" milliseconds=3\n"
        "Error from server (Forbidden): error when creating \"STDIN\": "
        + psa_denial("bad", "restricted:latest", RESTRICTED_VIOLATIONS)
        + "\n"
    )
    expect(response_codes(err) == [403], response_codes(err))
    expect(server_error(err) == ("Forbidden", psa_denial("bad", "restricted:latest", RESTRICTED_VIOLATIONS)),
           server_error(err))
    expect(server_error("Error from server (Invalid): namespaces \"x\" is invalid: y")
           == ("Invalid", 'namespaces "x" is invalid: y'), "invalid parse")
    expect(server_error("pod/p created\n") is None, "no error")
    v8 = ('I1 helper.go:246] "Response Body" body=<\n\t{"kind":"Status","code":422,"reason":"Invalid"}\n >\n'
          'I1 round_trippers.go:632] "Response" status="422 Unprocessable Entity" headers=<\n')
    expect(response_bodies(v8) == [{"kind": "Status", "code": 422, "reason": "Invalid"}], response_bodies(v8))
    expect(response_codes(v8) == [422], response_codes(v8))
    w = warnings_of('Warning: would violate PodSecurity "restricted:latest": x\npod/p created\nWarning: two\n')
    expect(w == ['would violate PodSecurity "restricted:latest": x', "two"], w)
    expect(exceeded("p3", "q", "pods=1", "pods=2", "pods=2")
           == 'pods "p3" is forbidden: exceeded quota: q, requested: pods=1, used: pods=2, limited: pods=2',
           "exceeded format")
    p = restricted_pod("ok")
    expect(p["spec"]["containers"][0]["securityContext"]["capabilities"]["drop"] == ["ALL"], p)
    expect(p["spec"]["securityContext"]["seccompProfile"]["type"] == "RuntimeDefault", p)
    expect(pod("h", host_network=True)["spec"]["hostNetwork"] is True, "hostNetwork")
    short = ", ".join(v.split(" (", 1)[0] for v in RESTRICTED_VIOLATIONS.split("), "))
    expect(short == RESTRICTED_SHORT, short)
    port = free_port()
    expect(0 < port < 65536, port)

    # Verify `--work-dir` creates a private child directory, preserves
    # pre-existing files on cleanup, and rejects symlink targets.
    base = Path(tempfile.mkdtemp(prefix="rk-psa-quota-selftest-"))
    try:
        sentinel = base / "preexisting.txt"
        sentinel.write_text("keep-me", encoding="utf-8")
        subdir = base / "preexisting-sub"
        subdir.mkdir()
        subfile = subdir / "nested.txt"
        subfile.write_text("nested-keep", encoding="utf-8")

        run_dir, parent_root = prepare_run_dir(str(base))
        expect(parent_root == base.resolve(strict=True), (parent_root, base))
        expect(run_dir.parent == parent_root and run_dir != parent_root, (run_dir, parent_root))
        expect(run_dir.is_dir() and not run_dir.is_symlink(), run_dir)
        expect((run_dir.stat().st_mode & 0o777) == 0o700, oct(run_dir.stat().st_mode))
        (run_dir / "ephemeral.log").write_text("temp", encoding="utf-8")

        cleanup_run_dir(run_dir, parent_root)
        expect(not run_dir.exists(), f"child run dir was not removed: {run_dir}")
        expect(base.is_dir(), f"work-dir parent was deleted: {base}")
        expect(sentinel.is_file() and sentinel.read_text(encoding="utf-8") == "keep-me", "sentinel lost")
        expect(subfile.is_file() and subfile.read_text(encoding="utf-8") == "nested-keep", "nested file lost")

        # Symlink `--work-dir` must be rejected.
        sym = base / "sym-work"
        sym.symlink_to(subdir)
        sym_rejected = False
        try:
            prepare_run_dir(str(sym))
        except GateFailure:
            sym_rejected = True
        expect(sym_rejected, "symlink --work-dir must be rejected")

        # Default (None) creates a fresh temp dir and cleans it up.
        auto_dir, auto_parent = prepare_run_dir(None)
        expect(auto_parent is None and auto_dir.is_dir(), (auto_dir, auto_parent))
        cleanup_run_dir(auto_dir, auto_parent)
        expect(not auto_dir.exists(), f"auto run dir was not removed: {auto_dir}")
    finally:
        shutil.rmtree(base, ignore_errors=True)

    log("self-test OK")
    return 0


# ---------------------------------------------------------------------------
# Live server + kubectl
# ---------------------------------------------------------------------------


class Server:
    """One release `rustkube-server-single --single-node --fake-runtime`."""

    def __init__(self, binary: Path, work: Path, startup_timeout: float):
        self.binary = binary
        self.work = work
        self.data = work / "data"
        self.kubeconfig = self.data / "admin.kubeconfig"
        self.log_path = work / "server.log"
        self.startup_timeout = startup_timeout
        self.proc: subprocess.Popen[bytes] | None = None
        self.api_port = free_port()
        self.metrics_port = free_port()

    def start(self) -> None:
        self.data.mkdir(parents=True, exist_ok=True)
        cmd = [
            str(self.binary), "server", "--single-node",
            "--data-dir", str(self.data),
            "--bind-addr", f"127.0.0.1:{self.api_port}",
            "--advertise-host", "127.0.0.1",
            "--metrics-bind-addr", f"127.0.0.1:{self.metrics_port}",
            "--node-name", NODE_NAME,
            "--fake-runtime", "--no-proxy", "--allow-volatile-wal",
        ]
        log(f"starting {' '.join(cmd)}")
        with open(self.log_path, "ab") as f:
            self.proc = subprocess.Popen(cmd, stdout=f, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
                                         start_new_session=True)

    def alive(self) -> bool:
        return self.proc is not None and self.proc.poll() is None

    def log_tail(self, n: int = 40) -> str:
        try:
            return "\n".join(self.log_path.read_text(errors="replace").splitlines()[-n:])
        except OSError:
            return "<no server log>"

    def stop(self) -> int | None:
        if self.proc is None:
            return None
        if self.proc.poll() is None:
            try:
                os.killpg(self.proc.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
            try:
                self.proc.wait(timeout=30)
            except subprocess.TimeoutExpired:
                os.killpg(self.proc.pid, signal.SIGKILL)
                self.proc.wait(timeout=10)
        return self.proc.returncode


class Kubectl:
    def __init__(self, binary: Path, server: Server, work: Path):
        self.binary = binary
        self.server = server
        self.home = work / "kubectl-home"
        self.home.mkdir(parents=True, exist_ok=True)

    def run(self, *args: str, stdin: dict | str | None = None, timeout: float = 60) -> subprocess.CompletedProcess[str]:
        cmd = [str(self.binary), f"--kubeconfig={self.server.kubeconfig}",
               f"--cache-dir={self.home / 'cache'}", *args]
        data = stdin if isinstance(stdin, str) or stdin is None else json.dumps(stdin)
        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(self.home), "LANG": "C.UTF-8"}
        try:
            return subprocess.run(cmd, input=data, capture_output=True, text=True, timeout=timeout, env=env)
        except subprocess.TimeoutExpired as e:
            return subprocess.CompletedProcess(cmd, 124, str(e.stdout or ""), f"{e.stderr or ''}\n<timeout>")

    def ok(self, *args: str, stdin: dict | str | None = None) -> subprocess.CompletedProcess[str]:
        r = self.run(*args, stdin=stdin)
        expect(r.returncode == 0, f"kubectl {' '.join(args)} failed rc={r.returncode}: {r.stderr.strip()}")
        return r

    def get_json(self, *args: str) -> dict:
        return json.loads(self.ok("get", *args, "-o", "json").stdout)

    def create(self, ns: str, doc: dict, *extra: str) -> subprocess.CompletedProcess[str]:
        return self.run("create", "-n", ns, "-f", "-", "-v=6", *extra, stdin=doc)

    def create_ok(self, ns: str, doc: dict) -> list[str]:
        r = self.create(ns, doc)
        expect(r.returncode == 0, f"create {doc['kind']} {doc['metadata']['name']} failed: {r.stderr.strip()[-2000:]}")
        expect(201 in response_codes(r.stderr), f"no 201 for {doc['metadata']['name']}: {response_codes(r.stderr)}")
        return warnings_of(r.stderr)

    def create_denied(self, ns: str, doc: dict, reason: str, code: int, message: str, *extra: str) -> None:
        r = self.create(ns, doc, *extra)
        name = doc["metadata"]["name"]
        expect(r.returncode != 0, f"{name}: expected denial, got success: {r.stdout.strip()}")
        expect(code in response_codes(r.stderr), f"{name}: expected HTTP {code}, saw {response_codes(r.stderr)}")
        got = server_error(r.stderr)
        expect(got == (reason, message), f"{name}: expected\n  ({reason}) {message}\ngot\n  {got}")


def wait_until(desc: str, timeout: float, fn) -> object:
    deadline = time.monotonic() + timeout
    last: object = None
    while time.monotonic() < deadline:
        last = fn()
        if last:
            return last
        time.sleep(0.25)
    raise GateFailure(f"timed out after {timeout}s waiting for {desc} (last={last!r})")


class Suite:
    def __init__(self, server: Server, k: Kubectl):
        self.server = server
        self.k = k
        self.results: list[tuple[str, str]] = []

    def check(self, name: str, fn) -> None:
        t0 = time.monotonic()
        fn()
        self.results.append((name, f"{time.monotonic() - t0:.2f}s"))
        log(f"PASS {name}")

    def make_ns(self, name: str, labels: dict[str, str]) -> None:
        self.k.ok("apply", "-f", "-", stdin=namespace(name, labels))
        # ServiceAccount admission needs the controller-created `default` SA.
        wait_until(f"serviceaccount {name}/default", 60,
                   lambda: self.k.run("get", "serviceaccount", "default", "-n", name).returncode == 0)

    def quota_status(self, ns: str, name: str) -> dict:
        return self.k.get_json("resourcequota", name, "-n", ns).get("status", {})

    def force_delete(self, ns: str, name: str) -> None:
        self.k.ok("delete", "pod", name, "-n", ns, "--grace-period=0", "--force")
        wait_until(f"pod {ns}/{name} gone", 30, lambda: self.k.run("get", "pod", name, "-n", ns).returncode != 0)

    # 1 ---------------------------------------------------------------------
    def discovery(self) -> None:
        v = json.loads(self.k.ok("version", "-o", "json").stdout)
        expect(v["clientVersion"]["gitVersion"] == KUBECTL_VERSION, v["clientVersion"])
        expect(v.get("serverVersion", {}).get("gitVersion"), v)
        out = self.k.ok("api-resources", "--api-group=", "-o", "name").stdout.split()
        for r in ("namespaces", "pods", "resourcequotas", "limitranges"):
            expect(r in out, f"{r} missing from api-resources: {out}")

    # 2 ---------------------------------------------------------------------
    def psa_restricted(self) -> None:
        ns = "psa-restricted"
        self.make_ns(ns, {LEVEL: "restricted", LEVEL_VERSION: "latest"})
        msg = psa_denial("bad", "restricted:latest", RESTRICTED_VIOLATIONS)
        self.k.create_denied(ns, pod("bad"), "Forbidden", 403, msg, "--dry-run=server")
        self.k.create_denied(ns, pod("bad"), "Forbidden", 403, msg)
        r = self.k.run("get", "pod", "bad", "-n", ns)
        expect(r.returncode != 0 and "NotFound" in r.stderr, f"denied pod was stored: {r.stdout}{r.stderr}")
        w = self.k.create_ok(ns, restricted_pod("good"))
        expect(w == [], f"compliant pod warned: {w}")

    def psa_baseline_and_warn(self) -> None:
        ns = "psa-baseline"
        self.make_ns(ns, {LEVEL: "baseline", LEVEL_VERSION: "v1.37", WARN: "restricted", WARN_VERSION: "latest"})
        priv = pod("priv", security={"privileged": True}, host_network=True)
        self.k.create_denied(ns, priv, "Forbidden", 403, psa_denial(
            "priv", "baseline:v1.37",
            'host namespaces (hostNetwork=true), privileged (container "c" must not set securityContext.privileged=true)'))
        w = self.k.create_ok(ns, pod("plain"))
        expect(w == [f'would violate PodSecurity "restricted:latest": {RESTRICTED_VIOLATIONS}'], f"warnings: {w}")
        self.k.get_json("pod", "plain", "-n", ns)

    def psa_controllers_warn_only(self) -> None:
        ns = "psa-restricted"
        tmpl = pod("ignored")
        deploy = {
            "apiVersion": "apps/v1", "kind": "Deployment", "metadata": {"name": "web"},
            "spec": {"replicas": 0, "selector": {"matchLabels": {"app": "web"}},
                     "template": {"metadata": {"labels": {"app": "web"}}, "spec": tmpl["spec"]}},
        }
        w = self.k.create_ok(ns, deploy)
        expect(w == [f'would violate PodSecurity "restricted:latest": {RESTRICTED_VIOLATIONS}'], f"warnings: {w}")
        self.k.ok("delete", "deployment", "web", "-n", ns)

    def psa_namespace_labels(self) -> None:
        # kubectl renders a cause-less `Invalid` status as `The <kind> "<name>"
        # is invalid`; the full upstream status is checked on the wire (-v=8).
        r = self.k.run("create", "-f", "-", "-v=8", stdin=namespace("psa-bogus", {LEVEL: "bogus"}))
        expect(r.returncode != 0 and 422 in response_codes(r.stderr), f"bogus level: {response_codes(r.stderr)}")
        expect(r.stderr.rstrip().endswith('The namespaces "psa-bogus" is invalid'), r.stderr[-500:])
        statuses = [b for b in response_bodies(r.stderr) if b.get("kind") == "Status"]
        expect(statuses and {k: statuses[-1].get(k) for k in ("code", "reason", "message", "details")} == {
            "code": 422,
            "reason": "Invalid",
            "message": f'namespaces "psa-bogus" is invalid: metadata.labels[{LEVEL}]: Invalid value: "bogus": '
                       "must be one of privileged, baseline, restricted",
            "details": {"name": "psa-bogus", "kind": "namespaces"},
        }, f"invalid-label status: {statuses}")
        r = self.k.run("label", "ns", "psa-baseline", f"{LEVEL}=restricted", "--overwrite")
        expect(r.returncode == 0, r.stderr)
        w = warnings_of(r.stderr)
        expect(w == [
            # `enforce-version=v1.37` still applies to the tightened level.
            'existing pods in namespace "psa-baseline" violate the new PodSecurity enforce level "restricted:v1.37"',
            f"plain: {RESTRICTED_SHORT}",
        ], f"tightening warnings: {w}")
        self.k.create_denied("psa-baseline", pod("plain2"), "Forbidden", 403,
                             psa_denial("plain2", "restricted:v1.37", RESTRICTED_VIOLATIONS))

    # 3 ---------------------------------------------------------------------
    def quota_pods(self) -> None:
        ns = "quota-pods"
        self.make_ns(ns, {})
        self.k.create_ok(ns, {"apiVersion": "v1", "kind": "ResourceQuota", "metadata": {"name": "q"},
                              "spec": {"hard": {"pods": "2"}}})
        st = self.quota_status(ns, "q")
        expect(st.get("hard") == {"pods": "2"} and st.get("used") == {"pods": "0"}, st)
        for n in ("p1", "p2"):
            self.k.create_ok(ns, pod(n))
        self.k.create_denied(ns, pod("p3"), "Forbidden", 403, exceeded("p3", "q", "pods=1", "pods=2", "pods=2"))
        expect(self.quota_status(ns, "q").get("used") == {"pods": "2"}, self.quota_status(ns, "q"))
        self.force_delete(ns, "p1")
        expect(self.quota_status(ns, "q").get("used") == {"pods": "1"}, self.quota_status(ns, "q"))
        self.k.create_ok(ns, pod("p3"))
        expect(self.quota_status(ns, "q").get("used") == {"pods": "2"}, self.quota_status(ns, "q"))

    def limitrange_and_cpu_quota(self) -> None:
        ns = "quota-compute"
        self.make_ns(ns, {})
        self.k.create_ok(ns, {
            "apiVersion": "v1", "kind": "LimitRange", "metadata": {"name": "lr"},
            "spec": {"limits": [{"type": "Container",
                                 "default": {"cpu": "200m", "memory": "128Mi"},
                                 "defaultRequest": {"cpu": "100m", "memory": "64Mi"},
                                 "max": {"cpu": "500m", "memory": "256Mi"}}]},
        })
        self.k.create_ok(ns, {"apiVersion": "v1", "kind": "ResourceQuota", "metadata": {"name": "compute"},
                              "spec": {"hard": {"requests.cpu": "250m", "requests.memory": "1Gi",
                                                "limits.memory": "1Gi"}}})
        # LimitRanger default injection.
        self.k.create_ok(ns, pod("a"))
        a = self.k.get_json("pod", "a", "-n", ns)
        res = a["spec"]["containers"][0].get("resources", {})
        expect(res == {"requests": {"cpu": "100m", "memory": "64Mi"},
                       "limits": {"cpu": "200m", "memory": "128Mi"}}, f"defaulted resources: {res}")
        ann = a["metadata"].get("annotations", {}).get(LIMIT_RANGER_ANNOTATION)
        expect(ann == "LimitRanger plugin set: cpu, memory request for container c; cpu, memory limit for container c",
               f"limit-ranger annotation: {ann}")
        # LimitRanger max rejection.
        self.k.create_denied(ns, pod("big", resources={"limits": {"cpu": "1"}}), "Forbidden", 403,
                             forbidden_pod("big", "maximum cpu usage per Container is 500m, but limit is 1"))
        # requests.cpu quota.
        self.k.create_ok(ns, pod("b"))
        self.k.create_denied(ns, pod("c3"), "Forbidden", 403,
                             exceeded("c3", "compute", "requests.cpu=100m", "requests.cpu=200m", "requests.cpu=250m"))
        used = self.quota_status(ns, "compute").get("used")
        expect(used == {"requests.cpu": "200m", "requests.memory": "128Mi", "limits.memory": "256Mi"}, used)
        d = self.k.ok("describe", "resourcequota", "compute", "-n", ns).stdout
        for row in (r"requests\.cpu\s+200m\s+250m", r"requests\.memory\s+128Mi\s+1Gi", r"limits\.memory\s+256Mi\s+1Gi"):
            expect(re.search(row, d), f"describe quota missing {row!r}:\n{d}")
        self.force_delete(ns, "a")
        self.k.create_ok(ns, pod("c3"))
        used = self.quota_status(ns, "compute").get("used")
        expect(used == {"requests.cpu": "200m", "requests.memory": "128Mi", "limits.memory": "256Mi"}, used)

    def memory_quota(self) -> None:
        ns = "quota-mem"
        self.make_ns(ns, {})
        self.k.create_ok(ns, {"apiVersion": "v1", "kind": "ResourceQuota", "metadata": {"name": "mem"},
                              "spec": {"hard": {"requests.memory": "100Mi"}}})
        self.k.create_denied(ns, pod("nores"), "Forbidden", 403,
                             forbidden_pod("nores", "failed quota: mem: must specify requests.memory for: c"))
        sized = {"requests": {"memory": "64Mi"}, "limits": {"memory": "64Mi"}}
        self.k.create_ok(ns, pod("m1", resources=sized))
        self.k.create_denied(ns, pod("m2", resources=sized), "Forbidden", 403,
                             exceeded("m2", "mem", "requests.memory=64Mi", "requests.memory=64Mi",
                                      "requests.memory=100Mi"))
        expect(self.quota_status(ns, "mem").get("used") == {"requests.memory": "64Mi"}, self.quota_status(ns, "mem"))

    def run_all(self) -> None:
        self.check("discovery", self.discovery)
        self.check("psa-restricted-enforce", self.psa_restricted)
        self.check("psa-baseline-enforce-and-warn-header", self.psa_baseline_and_warn)
        self.check("psa-controllers-warn-only", self.psa_controllers_warn_only)
        self.check("psa-namespace-labels", self.psa_namespace_labels)
        self.check("quota-pods", self.quota_pods)
        self.check("limitranger-defaults-max-and-cpu-quota", self.limitrange_and_cpu_quota)
        self.check("quota-memory", self.memory_quota)


def resolve_kubectl(explicit: str | None) -> Path:
    if explicit:
        return Path(explicit).resolve()
    sys.path.insert(0, str(SKEW_DIR))
    from skewharness import install as skew_install  # noqa: E402

    cache = Path(os.environ["SKEW_HARNESS_CACHE"]) if os.environ.get("SKEW_HARNESS_CACHE") \
        else skew_install.default_cache_dir()
    return skew_install.resolve(cache, "kubectl", KUBECTL_SLOT)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--self-test", action="store_true", help="offline helper checks only")
    ap.add_argument("--server-bin", help="release rustkube-server-single binary")
    ap.add_argument("--kubectl", default=os.environ.get("KUBECTL"), help=f"kubectl {KUBECTL_VERSION} (default: pinned)")
    ap.add_argument("--work-dir", help="work directory (default: a fresh temp dir)")
    ap.add_argument("--keep", action="store_true", help="keep the work directory")
    ap.add_argument("--startup-timeout", type=float, default=DEFAULT_STARTUP_TIMEOUT_S)
    args = ap.parse_args()
    if args.self_test:
        return self_test()
    if not args.server_bin:
        ap.error("--server-bin is required (or use --self-test)")
    server_bin = Path(args.server_bin).resolve()
    expect(server_bin.is_file() and os.access(server_bin, os.X_OK), f"not executable: {server_bin}")
    kubectl = resolve_kubectl(args.kubectl)
    work, work_parent = prepare_run_dir(args.work_dir)
    server = Server(server_bin, work, args.startup_timeout)
    k = Kubectl(kubectl, server, work)
    rc = 1
    try:
        server.start()
        wait_until("admin.kubeconfig", args.startup_timeout,
                   lambda: server.kubeconfig.is_file() or (not server.alive() and "exited"))
        expect(server.alive(), f"server exited during startup:\n{server.log_tail()}")
        wait_until("/readyz", args.startup_timeout,
                   lambda: k.run("get", "--raw", "/readyz", timeout=10).stdout.strip() == "ok")
        wait_until(f"node {NODE_NAME}", args.startup_timeout,
                   lambda: k.run("get", "node", NODE_NAME).returncode == 0)
        suite = Suite(server, k)
        suite.run_all()
        expect(server.alive(), f"server died during the suite:\n{server.log_tail()}")
        print(json.dumps({"gate": GATE, "kubectl": KUBECTL_VERSION, "server": str(server_bin),
                          "checks": dict(suite.results), "result": "PASS"}, indent=2))
        rc = 0
    except GateFailure as e:
        log(f"FAIL: {e}")
        log(f"server log tail:\n{server.log_tail()}")
    finally:
        code = server.stop()
        if rc == 0 and code not in (0, None):
            log(f"FAIL: server exit code {code} after SIGTERM\n{server.log_tail()}")
            rc = 1
        if args.keep or rc != 0:
            log(f"work dir kept: {work}")
        else:
            cleanup_run_dir(work, work_parent)
    return rc


if __name__ == "__main__":
    sys.exit(main())
