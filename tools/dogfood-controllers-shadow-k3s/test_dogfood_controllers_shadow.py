#!/usr/bin/env python3
# RustKube Phase-1 build-graph gate `dogfood-controllers-shadow-k3s`.
#
# `rustkube controller-manager --shadow-read-only` runs the RustKube Deployment,
# ReplicaSet and EndpointSlice controllers against a live cluster through a
# fail-closed read-only client (every POST/PUT/PATCH/DELETE refused before
# dispatch) and reports, per controller, where they would have written
# something different from what the cluster's own controller manager wrote.
#
# Modes (exactly one):
#   --self-test                 offline checks, no binaries, no network; safe under
#                               `python3`, `python3 -O` and `python3 -B -OO`
#                               (no `assert` statements and no docstrings are relied on)
#   --bin-dir DIR               live check against the SHIPPED binaries in DIR
#                               (`rustkube` + `rustkube-server-single`): starts a private
#                               loopback single-node server (--fake-runtime --audit-log,
#                               data dir inside the private workdir), applies rbac-readonly.yaml with the server's
#                               admin identity, mints a token for the read-only
#                               ServiceAccount, converges a Deployment + Service, then:
#                                 1. shadows with the read-only identity: exit 0, zero-diff
#                                    report, RBAC preflight read-only, and the server audit
#                                    log shows ONLY get/list/watch (+ SelfSubjectAccessReview
#                                    POSTs) from that identity;
#                                 2. shadows with the ADMIN identity: refused (exit 4) by the
#                                    preflight before any controller starts;
#                                 3. shadows with the ADMIN identity and --rbac-preflight=off:
#                                    the client gate alone keeps the over-privileged token from
#                                    sending a single non-read request (audit log).
#   --target-kubeconfig FILE    one shadow run against an EXTERNAL cluster (test VM; the
#                               operator applied rbac-readonly.yaml and handed over the
#                               read-only kubeconfig). Never applies anything; the harness
#                               only checks report / exit-code agreement and the verdict.
#
# Every artifact (kubeconfigs, tokens, reports, server data, audit log) lives in ONE
# private 0700 directory under $TMPDIR (secrets 0600) that is removed on exit,
# including on SIGTERM / SIGINT (exit 143 / 130), together with every child process
# group the harness started.
#
# Exit codes: 0 PASS, 1 FAIL, 2 usage, 130/143 interrupted.

from __future__ import annotations

import argparse
import base64
import http.client
import json
import os
import re
import shutil
import signal
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path

GATE = "dogfood-controllers-shadow-k3s"
HERE = Path(__file__).resolve().parent
RBAC_YAML = HERE / "rbac-readonly.yaml"

READ_VERBS = ("get", "list", "watch")
WRITE_VERBS = ("create", "update", "patch", "delete", "deletecollection")
SHADOW_NS = "rustkube-shadow"
SHADOW_SA = "rustkube-controller-shadow"
SHADOW_ROLE = "rustkube:controller-shadow:read-only"
SHADOW_USER = f"system:serviceaccount:{SHADOW_NS}:{SHADOW_SA}"
REPORT_SCHEMA = "rustkube.dev/controller-shadow-report/v1"
SHADOW_KINDS = (
    ("", "nodes"),
    ("", "pods"),
    ("", "services"),
    ("apps", "deployments"),
    ("apps", "replicasets"),
    ("discovery.k8s.io", "endpointslices"),
)
# 6 kinds x (3 reads + 5 writes) + 2 event kinds x 5 writes.
PREFLIGHT_REVIEWS = len(SHADOW_KINDS) * (len(READ_VERBS) + len(WRITE_VERBS)) + 2 * len(WRITE_VERBS)
VERDICT_EXIT = {"zero-diff": 0, "diverged": 1, "incomplete": 3}
EXIT_USAGE = 2
EXIT_REFUSED = 4
FAILURE_EXIT = {"usage": EXIT_USAGE, "error": 3, "refused": EXIT_REFUSED}
CONTROLLERS = ("deployment", "replicaset", "endpointslice")
E2E_NS = "shadow-e2e"


class GateFailure(Exception):
    pass


class Interrupted(Exception):
    def __init__(self, signum: int) -> None:
        super().__init__(f"signal {signum}")
        self.signum = signum


def expect(cond: object, msg: object = "check failed") -> None:
    if not cond:
        raise GateFailure(str(msg))


def log(msg: str) -> None:
    print(f"[{GATE}] {msg}", file=sys.stderr, flush=True)


# ---------------------------------------------------------------------------
# Cleanup registry: private workdirs + child process groups, run on exit and
# on SIGTERM / SIGINT.
# ---------------------------------------------------------------------------

_CLEANUPS: list = []


def _on_signal(signum: int, _frame: object) -> None:
    raise Interrupted(signum)


def install_signal_handlers() -> None:
    signal.signal(signal.SIGTERM, _on_signal)
    signal.signal(signal.SIGINT, _on_signal)


def run_cleanups() -> list[str]:
    errors: list[str] = []
    old = {s: signal.signal(s, signal.SIG_IGN) for s in (signal.SIGTERM, signal.SIGINT)}
    try:
        while _CLEANUPS:
            fn = _CLEANUPS.pop()
            try:
                fn()
            except Exception as e:  # noqa: BLE001 - cleanup must continue
                errors.append(f"cleanup {getattr(fn, '__name__', fn)}: {e}")
    finally:
        for s, h in old.items():
            signal.signal(s, h)
    return errors


def kill_group(proc: subprocess.Popen, grace: float = 5.0) -> None:
    if proc.poll() is not None:
        return
    for sig, wait in ((signal.SIGTERM, grace), (signal.SIGKILL, 5.0)):
        try:
            os.killpg(proc.pid, sig)
        except ProcessLookupError:
            return
        try:
            proc.wait(timeout=wait)
            return
        except subprocess.TimeoutExpired:
            continue


def spawn(cmd: list[str], **kw) -> subprocess.Popen:
    # Signals are deferred while the child is registered, so a SIGTERM can never
    # leave an unregistered process group behind.
    old = {s: signal.signal(s, signal.SIG_IGN) for s in (signal.SIGTERM, signal.SIGINT)}
    try:
        proc = subprocess.Popen(cmd, start_new_session=True, **kw)

        def stop_child(p: subprocess.Popen = proc) -> None:
            kill_group(p)

        _CLEANUPS.append(stop_child)
    finally:
        for s, h in old.items():
            signal.signal(s, h)
    return proc


class PrivateWorkdir:
    def __init__(self, base: str | None = None) -> None:
        base_dir = Path(base or tempfile.gettempdir())
        expect(base_dir.is_dir(), f"temp base {base_dir} is not a directory")
        self.base = base_dir.resolve()
        self.path = Path(tempfile.mkdtemp(prefix=f"rk-{GATE}-", dir=str(self.base)))
        os.chmod(self.path, 0o700)
        st = os.lstat(self.path)
        expect(stat.S_ISDIR(st.st_mode) and not stat.S_ISLNK(st.st_mode), "workdir is not a real dir")
        expect(st.st_uid == os.getuid(), "workdir not owned by us")
        expect(stat.S_IMODE(st.st_mode) == 0o700, f"workdir mode {oct(st.st_mode)}")
        expect(self.path.resolve().parent == self.base, "workdir escaped its temp base")

        def remove_workdir(p: Path = self.path) -> None:
            shutil.rmtree(p, ignore_errors=True)

        _CLEANUPS.append(remove_workdir)

    def confine(self, rel: str) -> Path:
        p = (self.path / rel).resolve()
        expect(p == self.path or self.path in p.parents, f"{rel!r} escapes the private workdir")
        return p

    def write_secret(self, rel: str, data: bytes | str) -> Path:
        p = self.confine(rel)
        p.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        raw = data.encode() if isinstance(data, str) else data
        fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
        try:
            os.write(fd, raw)
        finally:
            os.close(fd)
        return p

    def audit_permissions(self) -> list[str]:
        bad = []
        for root, dirs, files in os.walk(self.path):
            for name in dirs + files:
                p = Path(root) / name
                st = os.lstat(p)
                if stat.S_ISLNK(st.st_mode):
                    target = (Path(root) / os.readlink(p)).resolve()
                    if not (target == self.path or self.path in target.parents):
                        bad.append(f"{p}: symlink out of the workdir")
                elif stat.S_IMODE(st.st_mode) & 0o077:
                    bad.append(f"{p}: group/other access {oct(stat.S_IMODE(st.st_mode))}")
        return bad


# ---------------------------------------------------------------------------
# RBAC manifest: lint (mirror of rk_controller_manager::shadow::rbac) + parse
# ---------------------------------------------------------------------------


def _unquote(s: str) -> str:
    return s.strip().strip("\"'")


def _flow_items(v: str) -> list[str]:
    inner = v.strip().lstrip("[").rstrip("]").strip()
    return [_unquote(i) for i in inner.split(",")] if inner else []


def lint_rbac_yaml(text: str) -> list[str]:
    problems: list[str] = []
    list_key: str | None = None
    in_role_ref = False

    def check(key: str, item: str, n: int) -> None:
        if item == "*":
            problems.append(f"line {n}: wildcard {key} {item!r}")
        elif key == "verbs" and item not in READ_VERBS:
            problems.append(f"line {n}: verb {item!r} is not read-only (allowed: get, list, watch)")

    for n, raw in enumerate(text.splitlines(), 1):
        line = raw.split("#", 1)[0]
        t = line.strip()
        if not t:
            continue
        if not line.startswith(" ") and not t.startswith("-"):
            in_role_ref = t.startswith("roleRef:")
        if list_key and t.startswith("- ") and ":" not in t[2:]:
            check(list_key, _unquote(t[2:]), n)
            continue
        list_key = None
        body = t[2:] if t.startswith("- ") else t
        if ":" not in body:
            continue
        k, v = (x.strip() for x in body.split(":", 1))
        if k in ("verbs", "resources", "apiGroups"):
            if not v:
                list_key = k
            else:
                for item in _flow_items(v):
                    check(k, item, n)
        elif k == "aggregationRule":
            problems.append(f"line {n}: aggregationRule can silently add write verbs")
        elif k == "nonResourceURLs":
            problems.append(f"line {n}: nonResourceURLs are not needed by the shadow identity")
        elif k == "name" and in_role_ref and _unquote(v) != SHADOW_ROLE:
            problems.append(f"line {n}: roleRef binds the shadow subject to {_unquote(v)!r}, not {SHADOW_ROLE!r}")
    return problems


def _scalar(v: str) -> object:
    v = v.strip()
    if v.startswith("["):
        return _flow_items(v)
    if v in ("true", "false"):
        return v == "true"
    return _unquote(v)


def parse_manifest(text: str) -> list[dict]:
    """Block-YAML subset: maps, `- ` sequences (also at the parent's indent), flow lists."""
    docs: list[dict] = []
    for chunk in re.split(r"^---\s*$", text, flags=re.M):
        lines = []
        for raw in chunk.splitlines():
            if raw.strip() and not raw.lstrip().startswith("#"):
                lines.append([len(raw) - len(raw.lstrip(" ")), raw.strip()])
        if lines:
            doc, i = _parse_block(lines, 0, 0)
            expect(i == len(lines) and isinstance(doc, dict), "unparsed manifest lines")
            docs.append(doc)
    return docs


def _parse_block(lines: list, i: int, indent: int) -> tuple[object, int]:
    if lines[i][1].startswith("- "):
        seq = []
        while i < len(lines) and lines[i][0] == indent and lines[i][1].startswith("- "):
            item = lines[i][1][2:]
            if ":" in item:
                lines[i] = [indent + 2, item]
                val, i = _parse_map(lines, i, indent + 2)
            else:
                val, i = _scalar(item), i + 1
            seq.append(val)
        return seq, i
    return _parse_map(lines, i, indent)


def _parse_map(lines: list, i: int, indent: int) -> tuple[dict, int]:
    out: dict = {}
    while i < len(lines) and lines[i][0] == indent and not lines[i][1].startswith("- "):
        k, v = (x.strip() for x in lines[i][1].split(":", 1))
        i += 1
        if v:
            out[k] = _scalar(v)
        elif i < len(lines) and (lines[i][0] > indent or (lines[i][0] == indent and lines[i][1].startswith("- "))):
            out[k], i = _parse_block(lines, i, lines[i][0])
        else:
            out[k] = None
    return out, i


def manifest_problems(docs: list[dict]) -> list[str]:
    problems = []
    kinds = [d.get("kind") for d in docs]
    expect(kinds == ["Namespace", "ServiceAccount", "ClusterRole", "ClusterRoleBinding"], f"kinds {kinds}")
    role = docs[2]
    for r in role.get("rules") or []:
        for v in r.get("verbs") or []:
            if v not in READ_VERBS:
                problems.append(f"ClusterRole grants {v!r} on {r.get('resources')}")
    granted = {(g, res) for r in role.get("rules") or [] for g in r.get("apiGroups") or [] for res in r.get("resources") or []}
    if granted != set(SHADOW_KINDS):
        problems.append(f"ClusterRole resources {sorted(granted)} != {sorted(SHADOW_KINDS)}")
    binding = docs[3]
    if (binding.get("roleRef") or {}).get("name") != SHADOW_ROLE:
        problems.append(f"binding roleRef {binding.get('roleRef')}")
    subjects = binding.get("subjects") or []
    if subjects != [{"kind": "ServiceAccount", "name": SHADOW_SA, "namespace": SHADOW_NS}]:
        problems.append(f"binding subjects {subjects}")
    return problems


# ---------------------------------------------------------------------------
# Report / exit-code agreement, divergences, audit
# ---------------------------------------------------------------------------


def report_errors(obj: dict, exit_code: int, *, want_zero_diff: bool) -> list[str]:
    errs: list[str] = []
    if obj.get("ok") is False:
        kind = (obj.get("error") or {}).get("kind")
        code = (obj.get("error") or {}).get("exit_code")
        if FAILURE_EXIT.get(kind) != exit_code or code != exit_code:
            errs.append(f"failure object kind={kind} exit_code={code} disagrees with process exit {exit_code}")
        if want_zero_diff:
            errs.append(f"shadow run failed: {obj.get('error')}")
        return errs
    if obj.get("schema") != REPORT_SCHEMA or obj.get("mode") != "shadow-read-only":
        return [f"not a shadow report: schema={obj.get('schema')} mode={obj.get('mode')}"]
    verdict = obj.get("verdict")
    if VERDICT_EXIT.get(verdict) != exit_code:
        errs.append(f"verdict {verdict} disagrees with process exit {exit_code}")
    ctrls = obj.get("controllers") or {}
    total = sum(int(c.get("diverged", 0)) for c in ctrls.values())
    if total != obj.get("total_divergences"):
        errs.append(f"total_divergences {obj.get('total_divergences')} != sum of controllers {total}")
    for name, c in ctrls.items():
        if len(c.get("divergences") or []) != c.get("diverged"):
            errs.append(f"{name}: diverged={c.get('diverged')} but {len(c.get('divergences') or [])} divergences listed")
    if (verdict == "zero-diff") != (total == 0 and not obj.get("errors") and verdict != "incomplete"):
        errs.append(f"verdict {verdict} inconsistent with {total} divergences / errors {obj.get('errors')}")
    gate = obj.get("gate") or {}
    if gate.get("mutations_forwarded") != 0:
        errs.append(f"ZERO-WRITE INVARIANT: {gate.get('mutations_forwarded')} mutating request(s) forwarded")
    if gate.get("mutations_blocked") and verdict != "incomplete":
        errs.append(f"{gate.get('mutations_blocked')} refused mutation(s) but verdict {verdict}")
    pre = obj.get("rbac_preflight")
    if pre is not None and not (pre.get("reads_allowed") and pre.get("writes_denied")) and verdict != "incomplete":
        errs.append("identity is not read-only but the verdict is not incomplete")
    if want_zero_diff:
        if verdict != "zero-diff":
            errs.append(f"expected zero-diff, got {verdict}: {divergence_summary(obj)} errors={obj.get('errors')}")
        missing = [c for c in CONTROLLERS if c not in ctrls]
        if missing:
            errs.append(f"report lacks controllers {missing}")
        if gate.get("mutations_blocked"):
            errs.append(f"{gate.get('mutations_blocked')} mutation(s) had to be refused: {gate.get('blocked')}")
    return errs


def divergence_summary(obj: dict) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for name, c in (obj.get("controllers") or {}).items():
        items = [f"{d.get('kind')} {d.get('object')}" for d in c.get("divergences") or []]
        if items:
            out[name] = items
    return out


def audit_check(lines: list[str], user: str, *, allow_reviews: bool) -> tuple[int, int, list[str]]:
    """(reads, access reviews, violations) of `user` in JSON-lines audit records."""
    reads = reviews = 0
    bad: list[str] = []
    for raw in lines:
        raw = raw.strip()
        if not raw:
            continue
        rec = json.loads(raw)
        if (rec.get("user") or {}).get("username") != user:
            continue
        verb = rec.get("verb", "")
        if verb in READ_VERBS:
            reads += 1
        elif (
            allow_reviews
            and verb == "create"
            and rec.get("apiGroup") == "authorization.k8s.io"
            and rec.get("resource") == "selfsubjectaccessreviews"
        ):
            reviews += 1
        else:
            bad.append(f"{verb} {rec.get('path')} -> {rec.get('statusCode')}")
    return reads, reviews, bad


# ---------------------------------------------------------------------------
# Minimal HTTPS client for the server's admin kubeconfig
# ---------------------------------------------------------------------------


def kubeconfig_field(text: str, key: str) -> str:
    m = re.search(rf"^\s*{re.escape(key)}:\s*(\S+)\s*$", text, flags=re.M)
    expect(m is not None, f"kubeconfig has no {key}")
    return _unquote(m.group(1))


class Api:
    def __init__(self, work: PrivateWorkdir, kubeconfig: Path) -> None:
        text = kubeconfig.read_text(encoding="utf-8")
        self.server = kubeconfig_field(text, "server")
        self.ca_b64 = kubeconfig_field(text, "certificate-authority-data")
        url = re.match(r"https://([^:/]+):(\d+)", self.server)
        expect(url is not None, f"unexpected server URL {self.server}")
        self.host, self.port = url.group(1), int(url.group(2))
        expect(self.host in ("127.0.0.1", "localhost", "::1"), f"live mode only talks to loopback, not {self.host}")
        ca = work.write_secret("api/ca.crt", base64.b64decode(self.ca_b64))
        cert = work.write_secret("api/admin.crt", base64.b64decode(kubeconfig_field(text, "client-certificate-data")))
        key = work.write_secret("api/admin.key", base64.b64decode(kubeconfig_field(text, "client-key-data")))
        self.ctx = ssl.create_default_context(cafile=str(ca))
        self.ctx.check_hostname = False  # loopback; the cluster CA itself stays pinned
        self.ctx.load_cert_chain(str(cert), str(key))

    def call(self, method: str, path: str, body: dict | None = None) -> tuple[int, dict]:
        conn = http.client.HTTPSConnection(self.host, self.port, context=self.ctx, timeout=30)
        try:
            data = json.dumps(body).encode() if body is not None else None
            hdrs = {"Accept": "application/json"}
            if data is not None:
                hdrs["Content-Type"] = "application/json"
            conn.request(method, path, body=data, headers=hdrs)
            resp = conn.getresponse()
            raw = resp.read()
            try:
                return resp.status, json.loads(raw) if raw else {}
            except ValueError:
                return resp.status, {"raw": raw[:200].decode(errors="replace")}
        finally:
            conn.close()

    def get(self, path: str) -> dict:
        code, obj = self.call("GET", path)
        expect(code == 200, f"GET {path}: {code} {obj}")
        return obj

    def create(self, path: str, body: dict) -> dict:
        code, obj = self.call("POST", path, body)
        expect(code in (200, 201, 409), f"POST {path}: {code} {obj}")
        return obj


MANIFEST_PATHS = {
    "Namespace": "/api/v1/namespaces",
    "ServiceAccount": "/api/v1/namespaces/{ns}/serviceaccounts",
    "ClusterRole": "/apis/rbac.authorization.k8s.io/v1/clusterroles",
    "ClusterRoleBinding": "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings",
}


def read_only_kubeconfig(api: Api, token: str) -> str:
    return (
        "apiVersion: v1\nkind: Config\n"
        f"clusters:\n- name: shadow\n  cluster:\n    server: {api.server}\n"
        f"    certificate-authority-data: {api.ca_b64}\n"
        f"users:\n- name: {SHADOW_SA}\n  user:\n    token: {token}\n"
        f"contexts:\n- name: shadow\n  context:\n    cluster: shadow\n    user: {SHADOW_SA}\n"
        "current-context: shadow\n"
    )


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def wait_for(desc: str, fn, timeout: float, server: subprocess.Popen | None = None):
    deadline = time.monotonic() + timeout
    last: object = None
    while time.monotonic() < deadline:
        if server is not None:
            expect(server.poll() is None, f"server exited (rc={server.poll()}) while waiting for {desc}")
        try:
            last = fn()
            if last:
                return last
        except (OSError, GateFailure, http.client.HTTPException) as e:
            last = e
        time.sleep(0.5)
    raise GateFailure(f"timed out waiting for {desc} (last: {last})")


def workload(ns: str) -> tuple[dict, dict]:
    labels = {"app": "web"}
    dep = {
        "apiVersion": "apps/v1",
        "kind": "Deployment",
        "metadata": {"name": "web", "namespace": ns},
        "spec": {
            "replicas": 2,
            "selector": {"matchLabels": labels},
            "template": {
                "metadata": {"labels": labels},
                "spec": {
                    "containers": [
                        {"name": "web", "image": "registry.invalid/shadow/web:1", "ports": [{"name": "http", "containerPort": 8080}]}
                    ]
                },
            },
        },
    }
    svc = {
        "apiVersion": "v1",
        "kind": "Service",
        "metadata": {"name": "web", "namespace": ns},
        "spec": {"selector": labels, "ports": [{"name": "http", "port": 80, "targetPort": "http"}]},
    }
    return dep, svc


def cluster_fingerprint(api: Api) -> dict[str, str]:
    fp: dict[str, str] = {}
    for path in (
        f"/apis/apps/v1/namespaces/{E2E_NS}/deployments",
        f"/apis/apps/v1/namespaces/{E2E_NS}/replicasets",
        f"/api/v1/namespaces/{E2E_NS}/pods",
        f"/apis/discovery.k8s.io/v1/namespaces/{E2E_NS}/endpointslices",
    ):
        for item in api.get(path).get("items") or []:
            md = item.get("metadata") or {}
            fp[f"{path}/{md.get('name')}"] = f"{md.get('uid')}@{md.get('resourceVersion')}"
    return fp


def converged(api: Api) -> bool:
    d = api.get(f"/apis/apps/v1/namespaces/{E2E_NS}/deployments/web")
    st, spec = d.get("status") or {}, d.get("spec") or {}
    if st.get("observedGeneration", 0) < (d.get("metadata") or {}).get("generation", 1):
        return False
    if st.get("replicas") != spec.get("replicas") or st.get("updatedReplicas") != spec.get("replicas"):
        return False
    slices = api.get(
        f"/apis/discovery.k8s.io/v1/namespaces/{E2E_NS}/endpointslices?labelSelector=kubernetes.io%2Fservice-name%3Dweb"
    ).get("items") or []
    eps = [e for s in slices for e in (s.get("endpoints") or [])]
    return len(eps) == spec.get("replicas")


def settled(api: Api, quiet: float = 3.0) -> bool:
    a = cluster_fingerprint(api)
    time.sleep(quiet)
    return a == cluster_fingerprint(api) and converged(api)


# ---------------------------------------------------------------------------
# Shadow invocations
# ---------------------------------------------------------------------------


class ShadowRun:
    def __init__(self, rc: int, obj: dict, file_obj: dict | None, stderr: str, seq0: int, seq1: int) -> None:
        self.rc, self.obj, self.file_obj, self.stderr = rc, obj, file_obj, stderr
        self.seq0, self.seq1 = seq0, seq1


def run_shadow(rustkube: Path, work: PrivateWorkdir, name: str, kubeconfig: Path, extra: list[str], timeout: float) -> ShadowRun:
    report = work.confine(f"reports/{name}.json")
    report.parent.mkdir(mode=0o700, exist_ok=True)
    cmd = [
        str(rustkube),
        "controller-manager",
        "--shadow-read-only",
        "--kubeconfig",
        str(kubeconfig),
        "--report",
        str(report),
        "-o",
        "json",
        *extra,
    ]
    log(f"shadow run {name}: {' '.join(cmd[1:])}")
    proc = spawn(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env={**os.environ, "TMPDIR": str(work.path)})
    try:
        out, err = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        kill_group(proc)
        raise GateFailure(f"shadow run {name} timed out after {timeout}s") from None
    text = out.decode(errors="replace").strip()
    try:
        obj = json.loads(text)
    except ValueError:
        raise GateFailure(f"shadow run {name}: stdout is not one JSON object (rc={proc.returncode}): {text[:400]} {err[-800:]!r}") from None
    file_obj = json.loads(report.read_text(encoding="utf-8")) if report.is_file() else None
    return ShadowRun(proc.returncode, obj, file_obj, err.decode(errors="replace"), 0, 0)


def check_run(r: ShadowRun, name: str, *, want_rc: int, want_zero_diff: bool) -> None:
    expect(r.file_obj == r.obj, f"{name}: --report file and stdout disagree")
    errs = report_errors(r.obj, r.rc, want_zero_diff=want_zero_diff)
    expect(not errs, f"{name}: " + "; ".join(errs))
    expect(r.rc == want_rc, f"{name}: exit {r.rc}, want {want_rc}: {json.dumps(r.obj)[:1500]} {r.stderr[-800:]}")


def audit_lines(path: Path, seq0: int, seq1: int) -> list[str]:
    out = []
    for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
        try:
            seq = int(json.loads(raw).get("seq", 0))
        except ValueError:
            continue
        if seq0 < seq <= seq1:
            out.append(raw)
    return out


def last_seq(path: Path) -> int:
    seq = 0
    if path.is_file():
        for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
            try:
                seq = max(seq, int(json.loads(raw).get("seq", 0)))
            except ValueError:
                continue
    return seq


def admin_username(api: Api) -> str:
    code, obj = api.call(
        "POST",
        "/apis/authentication.k8s.io/v1/selfsubjectreviews",
        {"apiVersion": "authentication.k8s.io/v1", "kind": "SelfSubjectReview"},
    )
    user = (((obj.get("status") or {}).get("userInfo")) or {}).get("username") if code in (200, 201) else None
    expect(user, f"cannot learn the admin username (SelfSubjectReview -> {code} {obj})")
    return str(user)


def live(bin_dir: Path, work: PrivateWorkdir, settle: str, measure: str) -> list[str]:
    rustkube = bin_dir / "rustkube"
    for b in (rustkube, bin_dir / "rustkube-server-single"):
        expect(b.is_file() and os.access(b, os.X_OK), f"missing shipped binary {b}")
    data = work.confine("server")
    audit = work.confine("server-audit.jsonl")
    server_log = work.confine("server.log")
    port = free_port()
    cmd = [
        str(rustkube), "server", "--single-node", "--fake-runtime", "--no-proxy",
        "--data-dir", str(data), "--bind-addr", f"127.0.0.1:{port}", "--advertise-host", "127.0.0.1",
        "--metrics-bind-addr", f"127.0.0.1:{free_port()}", "--node-name", "shadow-node",
        "--wal-fdatasync", "--allow-volatile-wal", "--audit-log", str(audit),
    ]
    log(f"starting shipped server: {' '.join(cmd[1:])}")
    with open(server_log, "wb") as logf:
        server = spawn(cmd, stdin=subprocess.DEVNULL, stdout=logf, stderr=subprocess.STDOUT)
    admin_kc = data / "admin.kubeconfig"
    try:
        return _live_checks(rustkube, work, server, admin_kc, audit, settle, measure)
    except GateFailure as e:
        tail = server_log.read_text(encoding="utf-8", errors="replace")[-2500:]
        raise GateFailure(f"{e}\n--- server log tail ---\n{tail}") from None


def _live_checks(rustkube: Path, work: PrivateWorkdir, server: subprocess.Popen, admin_kc: Path, audit: Path, settle: str, measure: str) -> list[str]:
    passed: list[str] = []
    wait_for("admin kubeconfig", lambda: admin_kc.is_file() and admin_kc.stat().st_size > 0, 90, server)
    api = Api(work, admin_kc)
    wait_for("/readyz", lambda: api.call("GET", "/readyz")[0] == 200, 90, server)
    docs = parse_manifest(RBAC_YAML.read_text(encoding="utf-8"))
    expect(not manifest_problems(docs), manifest_problems(docs))
    for d in docs:
        ns = (d.get("metadata") or {}).get("namespace", "")
        api.create(MANIFEST_PATHS[d["kind"]].format(ns=ns), d)
    tok = api.create(
        f"/api/v1/namespaces/{SHADOW_NS}/serviceaccounts/{SHADOW_SA}/token",
        {"apiVersion": "authentication.k8s.io/v1", "kind": "TokenRequest", "spec": {"expirationSeconds": 3600}},
    )
    token = (tok.get("status") or {}).get("token")
    expect(token, f"TokenRequest returned no token: {tok}")
    ro_kc = work.write_secret("kubeconfigs/read-only.kubeconfig", read_only_kubeconfig(api, token))
    passed.append("rbac-readonly.yaml applied; read-only ServiceAccount token minted")

    api.create("/api/v1/namespaces", {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": E2E_NS}})
    dep, svc = workload(E2E_NS)
    api.create(f"/apis/apps/v1/namespaces/{E2E_NS}/deployments", dep)
    api.create(f"/api/v1/namespaces/{E2E_NS}/services", svc)
    wait_for("Deployment + EndpointSlice converged by the server's own controllers", lambda: converged(api), 120, server)
    wait_for("cluster settled", lambda: settled(api), 60, server)
    passed.append("server converged Deployment web (2 replicas) and its EndpointSlice")
    admin_user = admin_username(api)
    window = ["--settle", settle, "--measure", measure, "--sync-timeout", "60s"]

    # 1. Read-only identity: zero-diff, preflight read-only, audit shows reads only.
    s0 = last_seq(audit)
    r = run_shadow(rustkube, work, "read-only", ro_kc, window, 300)
    time.sleep(1.0)
    s1 = last_seq(audit)
    check_run(r, "read-only", want_rc=0, want_zero_diff=True)
    pre = r.obj.get("rbac_preflight") or {}
    expect(pre.get("reads_allowed") and pre.get("writes_denied"), f"preflight not read-only: {pre}")
    expect(pre.get("access_review_posts") == PREFLIGHT_REVIEWS, f"preflight posts {pre.get('access_review_posts')} != {PREFLIGHT_REVIEWS}")
    expect((r.obj.get("observed") or {}).get("deployments", 0) >= 1, f"observed nothing: {r.obj.get('observed')}")
    reads, reviews, bad = audit_check(audit_lines(audit, s0, s1), SHADOW_USER, allow_reviews=True)
    expect(not bad, f"read-only identity sent non-read requests: {bad}")
    expect(reviews == PREFLIGHT_REVIEWS, f"audit shows {reviews} access reviews, report says {PREFLIGHT_REVIEWS}")
    expect(reads > 0, "audit shows no reads by the shadow identity")
    passed.append(f"read-only shadow: zero-diff, preflight read-only, audit: {reads} reads + {reviews} access reviews, 0 writes")

    # 2. Over-privileged (admin) identity: refused by the preflight, nothing started.
    s0 = last_seq(audit)
    r = run_shadow(rustkube, work, "admin-refused", admin_kc, window, 120)
    time.sleep(1.0)
    s1 = last_seq(audit)
    check_run(r, "admin-refused", want_rc=EXIT_REFUSED, want_zero_diff=False)
    expect((r.obj.get("error") or {}).get("kind") == "refused", f"not refused: {r.obj}")
    expect((r.obj.get("rbac_preflight") or {}).get("writes_denied") is False, "refusal without a write-allowed check")
    reads, reviews, bad = audit_check(audit_lines(audit, s0, s1), admin_user, allow_reviews=True)
    expect(not bad and reads == 0, f"refused run still talked to the API: reads={reads} bad={bad}")
    passed.append(f"admin identity refused by the RBAC preflight (exit 4) after {reviews} access reviews, no controller started")

    # 3. Over-privileged token with the preflight OFF: the client gate alone holds.
    s0 = last_seq(audit)
    r = run_shadow(rustkube, work, "admin-gate-only", admin_kc, [*window, "--rbac-preflight", "off"], 300)
    time.sleep(1.0)
    s1 = last_seq(audit)
    check_run(r, "admin-gate-only", want_rc=0, want_zero_diff=True)
    reads, reviews, bad = audit_check(audit_lines(audit, s0, s1), admin_user, allow_reviews=False)
    expect(not bad and reviews == 0, f"over-privileged token sent non-read requests: {bad}")
    passed.append(f"admin token with --rbac-preflight=off: zero-diff, audit: {reads} reads and 0 non-read requests")
    return passed


def target(rustkube: Path, work: PrivateWorkdir, kubeconfig: Path, settle: str, measure: str) -> list[str]:
    expect(kubeconfig.is_file(), f"--target-kubeconfig {kubeconfig} is not a file")
    r = run_shadow(rustkube, work, "target", kubeconfig, ["--settle", settle, "--measure", measure], 900)
    check_run(r, "target", want_rc=0, want_zero_diff=True)
    return [f"target cluster: zero-diff ({json.dumps({k: v.get('intended_writes') for k, v in (r.obj.get('controllers') or {}).items()})} intended writes)"]


# ---------------------------------------------------------------------------
# Self-test (offline)
# ---------------------------------------------------------------------------


def _report(verdict: str, divs: dict[str, list[dict]] | None = None, **over) -> dict:
    ctrls = {}
    for c in CONTROLLERS:
        d = (divs or {}).get(c, [])
        ctrls[c] = {"intended_writes": len(d), "converged": 0, "diverged": len(d), "divergences": d}
    rep = {
        "schema": REPORT_SCHEMA,
        "mode": "shadow-read-only",
        "verdict": verdict,
        "total_divergences": sum(len(v) for v in (divs or {}).values()),
        "gate": {"reads_forwarded": 10, "mutations_blocked": 0, "mutations_forwarded": 0, "access_reviews_forwarded": 0, "blocked": []},
        "rbac_preflight": None,
        "controllers": ctrls,
        "errors": [],
    }
    rep.update(over)
    return rep


def _self_test_rbac() -> None:
    text = RBAC_YAML.read_text(encoding="utf-8")
    expect(lint_rbac_yaml(text) == [], f"shipped manifest not lint-clean: {lint_rbac_yaml(text)}")
    docs = parse_manifest(text)
    expect(manifest_problems(docs) == [], manifest_problems(docs))
    role = docs[2]
    expect(all(r["verbs"] == list(READ_VERBS) for r in role["rules"]), role)
    for w in WRITE_VERBS:
        expect(f'"{w}"' not in text, f"write verb {w} in manifest")
    bad = text.replace('verbs: ["get", "list", "watch"]', 'verbs: ["get", "list", "watch", "patch"]', 1)
    expect(len(lint_rbac_yaml(bad)) == 1, lint_rbac_yaml(bad))
    block = "rules:\n- apiGroups:\n  - apps\n  resources:\n  - '*'\n  verbs:\n  - list\n  - delete\naggregationRule:\n  x: []\nroleRef:\n  name: cluster-admin\n"
    probs = "\n".join(lint_rbac_yaml(block))
    for needle in ("'delete'", "wildcard resources", "aggregationRule", "cluster-admin"):
        expect(needle in probs, f"lint missed {needle}: {probs}")
    widened = text.replace('resources: ["endpointslices"]', 'resources: ["endpointslices", "secrets"]')
    expect(manifest_problems(parse_manifest(widened)), "extra resource not flagged")


def _self_test_reports() -> None:
    expect(report_errors(_report("zero-diff"), 0, want_zero_diff=True) == [], "clean report rejected")
    expect(report_errors(_report("zero-diff"), 1, want_zero_diff=True), "exit-code mismatch missed")
    div = {"replicaset": [{"kind": "pod-count", "object": "v1/pods/a/owner=web-1"}], "endpointslice": [{"kind": "endpoints", "object": "x/service=web"}]}
    diverged = _report("diverged", div)
    expect(report_errors(diverged, 1, want_zero_diff=False) == [], report_errors(diverged, 1, want_zero_diff=False))
    errs = " ".join(report_errors(diverged, 1, want_zero_diff=True))
    expect("expected zero-diff" in errs and "pod-count" in errs and "endpoints" in errs, errs)
    expect(set(divergence_summary(diverged)) == {"replicaset", "endpointslice"}, divergence_summary(diverged))
    lying = _report("zero-diff", div)
    expect(report_errors(lying, 0, want_zero_diff=False), "zero-diff verdict with divergences accepted")
    wrong_total = _report("diverged", div, total_divergences=1)
    expect(report_errors(wrong_total, 1, want_zero_diff=False), "total mismatch accepted")
    leaked = _report("zero-diff", gate={"mutations_forwarded": 1, "mutations_blocked": 0})
    expect(any("ZERO-WRITE" in e for e in report_errors(leaked, 0, want_zero_diff=False)), "forwarded mutation accepted")
    blocked = _report("zero-diff", gate={"mutations_forwarded": 0, "mutations_blocked": 2})
    expect(report_errors(blocked, 0, want_zero_diff=False), "refused mutations with a zero-diff verdict accepted")
    over = _report("zero-diff", rbac_preflight={"reads_allowed": True, "writes_denied": False})
    expect(report_errors(over, 0, want_zero_diff=False), "over-privileged identity with a zero-diff verdict accepted")
    incomplete = _report("incomplete", errors=["measure: boom"])
    expect(report_errors(incomplete, 3, want_zero_diff=False) == [], "incomplete report rejected")
    for kind, code in FAILURE_EXIT.items():
        f = {"ok": False, "error": {"kind": kind, "exit_code": code}}
        expect(report_errors(f, code, want_zero_diff=False) == [], f"{kind} failure rejected")
        expect(report_errors(f, 0, want_zero_diff=False), f"{kind} failure with exit 0 accepted")
        expect(report_errors(f, code, want_zero_diff=True), f"{kind} failure accepted as zero-diff")
    expect(report_errors({"schema": "x"}, 0, want_zero_diff=False), "foreign JSON accepted")


def _self_test_audit() -> None:
    lines = [
        json.dumps({"seq": 1, "user": {"username": SHADOW_USER}, "verb": "list", "apiGroup": "", "resource": "pods"}),
        json.dumps({"seq": 2, "user": {"username": SHADOW_USER}, "verb": "watch", "apiGroup": "apps", "resource": "replicasets"}),
        json.dumps({"seq": 3, "user": {"username": SHADOW_USER}, "verb": "create", "apiGroup": "authorization.k8s.io", "resource": "selfsubjectaccessreviews"}),
        json.dumps({"seq": 4, "user": {"username": "system:kube-controller-manager"}, "verb": "update", "resource": "replicasets"}),
        "",
    ]
    expect(audit_check(lines, SHADOW_USER, allow_reviews=True) == (2, 1, []), audit_check(lines, SHADOW_USER, allow_reviews=True))
    r, v, bad = audit_check(lines, SHADOW_USER, allow_reviews=False)
    expect(r == 2 and v == 0 and len(bad) == 1, "access review accepted with reviews disallowed")
    write = json.dumps({"seq": 5, "user": {"username": SHADOW_USER}, "verb": "create", "apiGroup": "", "resource": "pods", "path": "/api/v1/namespaces/a/pods"})
    expect(len(audit_check([*lines, write], SHADOW_USER, allow_reviews=True)[2]) == 1, "pod create by the shadow identity missed")


def _self_test_workdir() -> None:
    base = Path(tempfile.mkdtemp(prefix="rk-shadow-selftest-"))
    try:
        mark = len(_CLEANUPS)
        w = PrivateWorkdir(str(base))
        expect(w.path.parent == base.resolve() and stat.S_IMODE(os.stat(w.path).st_mode) == 0o700, "workdir placement/mode")
        p = w.write_secret("kubeconfigs/ro.kubeconfig", "token: abc\n")
        expect(stat.S_IMODE(os.stat(p).st_mode) == 0o600, "secret mode")
        for escape in ("../outside", "/etc/passwd", "a/../../x"):
            try:
                w.confine(escape)
            except GateFailure:
                continue
            raise GateFailure(f"confine({escape!r}) did not refuse")
        try:
            w.write_secret("kubeconfigs/ro.kubeconfig", "again")
            raise GateFailure("secret overwrite not refused")
        except FileExistsError:
            pass
        os.symlink("/etc", w.path / "link-out")
        expect(any("symlink out" in b for b in w.audit_permissions()), "escaping symlink not flagged")
        os.unlink(w.path / "link-out")
        (w.path / "loose").write_text("x")
        os.chmod(w.path / "loose", 0o644)
        expect(any("group/other" in b for b in w.audit_permissions()), "loose permissions not flagged")
        os.chmod(w.path / "loose", 0o600)
        expect(w.audit_permissions() == [], w.audit_permissions())
        while len(_CLEANUPS) > mark:
            _CLEANUPS.pop()()
        expect(not w.path.exists(), "workdir survived cleanup")
    finally:
        shutil.rmtree(base, ignore_errors=True)


def _interpreter_flags() -> list[str]:
    flags = ["-O"] * min(sys.flags.optimize, 2)
    if sys.flags.dont_write_bytecode:
        flags.insert(0, "-B")
    return flags


def _sigterm_child() -> int:
    install_signal_handlers()
    try:
        w = PrivateWorkdir()
        w.write_secret("kubeconfigs/token.kubeconfig", "token: secret\n")
        sleeper = spawn([sys.executable, "-c", "import time; time.sleep(120)"], stdin=subprocess.DEVNULL)
        print(json.dumps({"workdir": str(w.path), "pid": sleeper.pid}), flush=True)
        time.sleep(120)
        return 1
    except Interrupted as e:
        errs = run_cleanups()
        return 1 if errs else 128 + e.signum


def _pid_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    try:
        st = Path(f"/proc/{pid}/stat").read_text()
        return st.rsplit(")", 1)[1].split()[0] != "Z"
    except OSError:
        return True


def _self_test_sigterm() -> None:
    cmd = [sys.executable, *_interpreter_flags(), str(Path(__file__).resolve()), "--self-test-sigterm-child"]
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, start_new_session=True)
    try:
        line = proc.stdout.readline()
        expect(line, f"child printed nothing: {proc.stderr.read() if proc.poll() is not None else ''}")
        info = json.loads(line)
        workdir, pid = Path(info["workdir"]), int(info["pid"])
        expect(workdir.is_dir() and _pid_alive(pid), "child state not set up")
        expect(Path(tempfile.gettempdir()).resolve() in workdir.resolve().parents, f"workdir {workdir} not under TMPDIR")
        proc.send_signal(signal.SIGTERM)
        rc = proc.wait(timeout=30)
        expect(rc == 128 + signal.SIGTERM, f"SIGTERM exit {rc} != 143: {proc.stderr.read()}")
        expect(not workdir.exists(), f"workdir {workdir} survived SIGTERM")
        deadline = time.monotonic() + 10
        while _pid_alive(pid) and time.monotonic() < deadline:
            time.sleep(0.1)
        expect(not _pid_alive(pid), f"child process {pid} survived SIGTERM")
    finally:
        if proc.poll() is None:
            kill_group(proc)


def self_test() -> int:
    checks = (
        ("rbac-read-only-lint", _self_test_rbac),
        ("report-exit-code-agreement", _self_test_reports),
        ("divergence-and-audit-detection", _self_test_audit),
        ("private-tempdir-confinement", _self_test_workdir),
        ("sigterm-cleanup", _self_test_sigterm),
    )
    for name, fn in checks:
        fn()
        log(f"self-test {name}: OK")
    print(f"{GATE}: self-test OK ({len(checks)} checks, optimize={sys.flags.optimize})", flush=True)
    return 0


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="test_dogfood_controllers_shadow.py")
    mode = ap.add_mutually_exclusive_group(required=True)
    mode.add_argument("--self-test", action="store_true")
    mode.add_argument("--self-test-sigterm-child", action="store_true", help=argparse.SUPPRESS)
    mode.add_argument("--bin-dir", type=Path)
    mode.add_argument("--target-kubeconfig", type=Path)
    ap.add_argument("--rustkube", type=Path, help="rustkube binary for --target-kubeconfig")
    ap.add_argument("--settle", default="5s")
    ap.add_argument("--measure", default="8s")
    try:
        args = ap.parse_args(argv)
    except SystemExit as e:
        return EXIT_USAGE if e.code else 0
    if args.self_test_sigterm_child:
        return _sigterm_child()
    install_signal_handlers()
    t0 = time.monotonic()
    try:
        _self_test_rbac()
        _self_test_reports()
        if args.self_test:
            return self_test()
        work = PrivateWorkdir()
        if args.bin_dir is not None:
            passed = live(args.bin_dir.resolve(), work, args.settle, args.measure)
        else:
            rk = args.rustkube or shutil.which("rustkube")
            if rk is None:
                log("--target-kubeconfig needs --rustkube PATH (or rustkube on PATH)")
                return EXIT_USAGE
            passed = target(Path(rk).resolve(), work, args.target_kubeconfig.resolve(), args.settle, args.measure)
        loose = work.audit_permissions()
        expect(not loose, f"private workdir hygiene: {loose}")
        for p in passed:
            log(f"PASS {p}")
        print(f"{GATE}: PASS ({len(passed)} checks, {time.monotonic() - t0:.1f}s)", flush=True)
        return 0
    except Interrupted as e:
        log(f"interrupted by {signal.Signals(e.signum).name}; cleaning up")
        return 128 + e.signum
    except GateFailure as e:
        print(f"{GATE}: FAIL: {e}", file=sys.stderr, flush=True)
        return 1
    finally:
        for err in run_cleanups():
            log(err)


if __name__ == "__main__":
    sys.exit(main())
