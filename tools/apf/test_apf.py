#!/usr/bin/env python3
"""Release gate for graph node `rk-apf` (API Priority and Fairness on the shipped server).

Drives the RELEASE `rustkube-server-single` binary
(`server --single-node --fake-runtime --no-proxy`) with the real pinned
`kubectl v1.37.3` (slot `1.37` of `tools/kubectl-skew-harness/versions.json`)
and proves the three exit criteria end to end:

1. Served bootstrap: `flowcontrol.apiserver.k8s.io/v1` is discoverable and serves
   the 11 upstream bootstrap FlowSchemas and 8 PriorityLevelConfigurations (exact
   upstream v1.37.3 specs, `apf.kubernetes.io/autoupdate-spec: "true"`, `Dangling`
   status written by the config consumer, kubectl tables). Admin edits are honoured
   the upstream way: a mandatory spec edit is rejected, a suggested object whose
   auto-update annotation is `false` keeps the admin spec across a restart, and a
   deleted suggested object is recreated.
2. `X-Kubernetes-PF-FlowSchema-UID` / `X-Kubernetes-PF-PriorityLevel-UID` equal the
   live stored `metadata.uid` of the matched objects, for admin (`exempt`),
   leader-election ServiceAccount (`system-leader-election`/`leader-election`),
   anonymous (`global-default`), a custom schema, and `catch-all`, through both
   kubectl (`-v=8` response headers) and a raw client, also after a recreate (live
   reload) and after a server restart (UIDs and resourceVersions stable).
3. Non-starvation: while a custom low-concurrency level (1 share, no borrowing,
   `Reject`) and `catch-all` are flooded by many concurrent processes (the custom
   level MUST shed with `429` + `Retry-After` + PF headers), every leader-election
   lease get/create/update (raw client and kubectl) succeeds, is classified into
   `leader-election`, and none is rejected or starved (bounded latency).

Stdlib only. `--self-test` exercises the pure logic offline (also under
`PYTHONOPTIMIZE=1`: no `assert` statements are used for checks).
"""

from __future__ import annotations

import argparse
import base64
import http.client
import json
import os
import pathlib
import re
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from typing import Any, Callable

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
SKEW_DIR = REPO_ROOT / "tools" / "kubectl-skew-harness"

GROUP = "flowcontrol.apiserver.k8s.io"
GROUP_VERSION = f"{GROUP}/v1"
FS_PATH = f"/apis/{GROUP_VERSION}/flowschemas"
PL_PATH = f"/apis/{GROUP_VERSION}/prioritylevelconfigurations"
AUTOUPDATE = "apf.kubernetes.io/autoupdate-spec"
HDR_FS = "x-kubernetes-pf-flowschema-uid"
HDR_PL = "x-kubernetes-pf-prioritylevel-uid"
KUBECTL_SLOT = "1.37"
KUBECTL_VERSION = "v1.37.3"

# Upstream v1.37.3 `apiserver/pkg/apis/flowcontrol/bootstrap/default.go`.
# name -> (priority level, matchingPrecedence, distinguisher type or None)
FS_EXPECT: dict[str, tuple[str, int, str | None]] = {
    "exempt": ("exempt", 1, None),
    "probes": ("exempt", 2, None),
    "system-leader-election": ("leader-election", 100, "ByUser"),
    "system-node-high": ("node-high", 400, "ByUser"),
    "system-nodes": ("system", 500, "ByUser"),
    "kube-controller-manager": ("workload-high", 800, "ByNamespace"),
    "kube-scheduler": ("workload-high", 800, "ByNamespace"),
    "kube-system-service-accounts": ("workload-high", 900, "ByNamespace"),
    "service-accounts": ("workload-low", 9000, "ByUser"),
    "global-default": ("global-default", 9900, "ByUser"),
    "catch-all": ("catch-all", 10000, "ByUser"),
}
# name -> None (Exempt) or (shares, lendable, limitResponse type, (queues, handSize, qll) or None)
PL_EXPECT: dict[str, tuple[int, int, str, tuple[int, int, int] | None] | None] = {
    "exempt": None,
    "catch-all": (5, 0, "Reject", None),
    "system": (30, 33, "Queue", (64, 6, 50)),
    "node-high": (40, 25, "Queue", (64, 6, 50)),
    "leader-election": (10, 0, "Queue", (16, 4, 50)),
    "workload-high": (40, 50, "Queue", (128, 6, 50)),
    "workload-low": (100, 90, "Queue", (128, 6, 50)),
    "global-default": (20, 50, "Queue", (128, 6, 50)),
}
MANDATORY_FS = ("exempt", "catch-all")
LE_SUBJECTS = [
    {"kind": "User", "user": {"name": "system:kube-controller-manager"}},
    {"kind": "User", "user": {"name": "system:kube-scheduler"}},
    {"kind": "ServiceAccount", "serviceAccount": {"name": "*", "namespace": "kube-system"}},
]
LE_RULE = {
    "verbs": ["get", "create", "update"],
    "apiGroups": ["coordination.k8s.io"],
    "resources": ["leases"],
    "namespaces": ["*"],
}
FS_COLUMNS = ["NAME", "PRIORITYLEVEL", "MATCHINGPRECEDENCE", "DISTINGUISHERMETHOD", "AGE", "MISSINGPL"]
PL_COLUMNS = ["NAME", "TYPE", "NOMINALCONCURRENCYSHARES", "QUEUES", "HANDSIZE", "QUEUELENGTHLIMIT", "AGE"]

GATE_NS = "apf-gate"
LE_SA = "apf-gate-leader"  # kube-system ServiceAccount -> system-leader-election
FLOOD_SA = "apf-gate-flooder"  # apf-gate ServiceAccount -> custom tiny level
CATCHALL_SA = "apf-gate-catchall"  # apf-gate ServiceAccount -> catch-all (after admin edits)
TINY_PL = "apf-gate-tiny"
FLOOD_FS = "apf-gate-flood"
LEASE = "apf-gate-le"  # raw-client lease
KLEASE = "apf-gate-le-kubectl"  # kubectl-driven lease
NOBODY = "apf-gate-nobody"


class GateError(Exception):
    """A failed gate check."""


def check(cond: bool, msg: str) -> None:
    if not cond:
        raise GateError(msg)


def log(msg: str) -> None:
    print(f"[apf-gate {time.strftime('%H:%M:%S')}] {msg}", file=sys.stderr, flush=True)


def wait_until(desc: str, timeout: float, fn: Callable[[], Any], interval: float = 0.25) -> Any:
    deadline = time.monotonic() + timeout
    last: Any = None
    while True:
        try:
            last = fn()
            if last:
                return last
        except GateError as e:
            last = e
        if time.monotonic() >= deadline:
            raise GateError(f"timed out after {timeout:.0f}s waiting for {desc} (last: {last})")
        time.sleep(interval)


# ---------------------------------------------------------------------------
# Pure verification logic (covered by --self-test)
# ---------------------------------------------------------------------------


def by_name(items: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    return {o.get("metadata", {}).get("name", ""): o for o in items}


def verify_flow_schemas(items: list[dict[str, Any]], *, edited: frozenset[str] = frozenset()) -> list[str]:
    """Returns problems with the served bootstrap FlowSchemas (empty = OK)."""
    errs: list[str] = []
    got = by_name(items)
    for name, (pl, prec, dist) in FS_EXPECT.items():
        fs = got.get(name)
        if fs is None:
            errs.append(f"FlowSchema {name} missing")
            continue
        meta, spec = fs.get("metadata", {}), fs.get("spec", {})
        if not meta.get("uid"):
            errs.append(f"FlowSchema {name}: empty metadata.uid")
        want_ann = "false" if name in edited else "true"
        if (meta.get("annotations") or {}).get(AUTOUPDATE) != want_ann:
            errs.append(f"FlowSchema {name}: {AUTOUPDATE} != {want_ann!r}: {meta.get('annotations')}")
        if name in edited:
            continue
        if spec.get("priorityLevelConfiguration", {}).get("name") != pl:
            errs.append(f"FlowSchema {name}: priority level {spec.get('priorityLevelConfiguration')} != {pl}")
        if spec.get("matchingPrecedence") != prec:
            errs.append(f"FlowSchema {name}: precedence {spec.get('matchingPrecedence')} != {prec}")
        got_dist = (spec.get("distinguisherMethod") or {}).get("type")
        if got_dist != dist:
            errs.append(f"FlowSchema {name}: distinguisher {got_dist} != {dist}")
        conds = {c.get("type"): c for c in (fs.get("status") or {}).get("conditions") or []}
        dangling = conds.get("Dangling")
        if dangling is None or dangling.get("status") != "False":
            errs.append(f"FlowSchema {name}: Dangling condition not False: {dangling}")
    le = got.get("system-leader-election")
    if le is not None and "system-leader-election" not in edited:
        rules = le.get("spec", {}).get("rules") or []
        if len(rules) != 1:
            errs.append(f"system-leader-election: {len(rules)} rules")
        else:
            r = rules[0]
            subj = sorted(json.dumps(s, sort_keys=True) for s in r.get("subjects") or [])
            if subj != sorted(json.dumps(s, sort_keys=True) for s in LE_SUBJECTS):
                errs.append(f"system-leader-election subjects {r.get('subjects')}")
            rr = r.get("resourceRules") or []
            if len(rr) != 1 or {k: rr[0].get(k) for k in LE_RULE} != LE_RULE or rr[0].get("clusterScope"):
                errs.append(f"system-leader-election resourceRules {rr}")
            if r.get("nonResourceRules"):
                errs.append("system-leader-election has nonResourceRules")
    return errs


def verify_priority_levels(items: list[dict[str, Any]]) -> list[str]:
    errs: list[str] = []
    got = by_name(items)
    for name, want in PL_EXPECT.items():
        pl = got.get(name)
        if pl is None:
            errs.append(f"PriorityLevelConfiguration {name} missing")
            continue
        meta, spec = pl.get("metadata", {}), pl.get("spec", {})
        if not meta.get("uid"):
            errs.append(f"PriorityLevelConfiguration {name}: empty metadata.uid")
        if (meta.get("annotations") or {}).get(AUTOUPDATE) != "true":
            errs.append(f"PriorityLevelConfiguration {name}: {AUTOUPDATE} != 'true'")
        if want is None:
            ex = spec.get("exempt") or {}
            if spec.get("type") != "Exempt" or spec.get("limited") is not None:
                errs.append(f"PriorityLevelConfiguration {name}: not Exempt: {spec}")
            if (ex.get("nominalConcurrencyShares"), ex.get("lendablePercent")) != (0, 0):
                errs.append(f"PriorityLevelConfiguration {name}: exempt tunables {ex}")
            continue
        shares, lendable, lr_type, queuing = want
        lim = spec.get("limited") or {}
        lr = lim.get("limitResponse") or {}
        q = lr.get("queuing")
        got_q = None if q is None else (q.get("queues"), q.get("handSize"), q.get("queueLengthLimit"))
        got_t = (spec.get("type"), lim.get("nominalConcurrencyShares"), lim.get("lendablePercent"),
                 lim.get("borrowingLimitPercent"), lr.get("type"), got_q, spec.get("exempt"))
        want_t = ("Limited", shares, lendable, None, lr_type, queuing, None)
        if got_t != want_t:
            errs.append(f"PriorityLevelConfiguration {name}: {got_t} != {want_t}")
    return errs


def header_uids(headers: Any) -> tuple[str, str]:
    """(FlowSchema UID, PriorityLevel UID) from an http.client / email.Message header map."""
    fs = pl = ""
    for k, v in headers.items():
        lk = k.lower()
        if lk == HDR_FS:
            fs = v.strip()
        elif lk == HDR_PL:
            pl = v.strip()
    return fs, pl


_URL_RE = re.compile(r"(https://[^\s\"'<>]+)")
_HDR_RE = re.compile(r"(X-Kubernetes-Pf-(?:Flowschema|Prioritylevel)-Uid)\s*[:=]\s*\"?([0-9A-Za-z-]+)", re.I)


def kubectl_pf_headers(stderr: str) -> list[tuple[str, str, str]]:
    """Parses `kubectl -v=8` logs into `(url, fs_uid, pl_uid)` per response that carried PF headers.

    Works for both the legacy (`Response Headers:` block) and the structured
    (`"Response" ... headers=<...>`) client-go round-tripper formats: each header
    is attributed to the most recent URL logged before it.
    """
    out: dict[int, list[str]] = {}
    urls: list[str] = []
    cur = -1
    for line in stderr.splitlines():
        m = _URL_RE.search(line)
        if m and "Response Body" not in line:
            urls.append(m.group(1))
            cur = len(urls) - 1
        for h in _HDR_RE.finditer(line):
            if cur < 0:
                continue
            slot = out.setdefault(cur, ["", ""])
            slot[0 if "flowschema" in h.group(1).lower() else 1] = h.group(2)
    return [(urls[i], v[0], v[1]) for i, v in sorted(out.items())]


def merge_flood(results: list[dict[str, Any]]) -> dict[str, Any]:
    total: dict[str, Any] = {"codes": {}, "fs": {}, "pl": {}, "rejected_missing_retry_after": 0,
                             "rejected_missing_pf": 0, "transport_errors": 0, "requests": 0}
    for r in results:
        for key in ("codes", "fs", "pl"):
            for k, v in r.get(key, {}).items():
                total[key][k] = total[key].get(k, 0) + v
        for key in ("rejected_missing_retry_after", "rejected_missing_pf", "transport_errors", "requests"):
            total[key] += r.get(key, 0)
    return total


def evaluate_flood(name: str, flood: dict[str, Any], fs_uid: str, pl_uid: str, *, must_shed: bool) -> list[str]:
    errs: list[str] = []
    codes = flood["codes"]
    if flood["requests"] == 0:
        return [f"{name}: flood issued no requests"]
    unexpected = {c: n for c, n in codes.items() if c not in ("200", "429")}
    if unexpected:
        errs.append(f"{name}: unexpected statuses {unexpected}")
    if must_shed and codes.get("429", 0) == 0:
        errs.append(f"{name}: flood was never shed (no 429 in {flood['requests']} requests)")
    if codes.get("200", 0) == 0:
        errs.append(f"{name}: flood got no 200 at all")
    if set(flood["fs"]) != {fs_uid}:
        errs.append(f"{name}: FlowSchema UIDs {flood['fs']} != {{{fs_uid}}}")
    if set(flood["pl"]) != {pl_uid}:
        errs.append(f"{name}: PriorityLevel UIDs {flood['pl']} != {{{pl_uid}}}")
    if flood["rejected_missing_retry_after"]:
        errs.append(f"{name}: {flood['rejected_missing_retry_after']} 429s without Retry-After")
    if flood["rejected_missing_pf"]:
        errs.append(f"{name}: {flood['rejected_missing_pf']} 429s without PF headers")
    return errs


def evaluate_leader(samples: list[dict[str, Any]], fs_uid: str, pl_uid: str, max_latency: float,
                    min_samples: int) -> list[str]:
    errs: list[str] = []
    if len(samples) < min_samples:
        errs.append(f"leader-election: only {len(samples)} samples (< {min_samples})")
    for s in samples:
        what = f"leader-election {s['via']} {s['op']}"
        if s.get("error"):
            errs.append(f"{what}: {s['error']}")
            continue
        if s["status"] == 429:
            errs.append(f"{what}: REJECTED 429 (starved)")
        elif not 200 <= s["status"] < 300:
            errs.append(f"{what}: HTTP {s['status']}")
        if (s["fs"], s["pl"]) != (fs_uid, pl_uid):
            errs.append(f"{what}: classified as ({s['fs']}, {s['pl']}) not ({fs_uid}, {pl_uid})")
        if s["latency"] > max_latency:
            errs.append(f"{what}: latency {s['latency']:.3f}s > {max_latency}s")
    return errs


def table_header(text: str) -> list[str]:
    lines = [ln for ln in text.splitlines() if ln.strip()]
    return lines[0].split() if lines else []


def sa_kubeconfig(server: str, ca_pem: bytes, token: str) -> dict[str, Any]:
    return {
        "apiVersion": "v1",
        "kind": "Config",
        "clusters": [{"name": "rk", "cluster": {
            "server": server, "certificate-authority-data": base64.b64encode(ca_pem).decode()}}],
        "users": [{"name": "sa", "user": {"token": token}}],
        "contexts": [{"name": "sa", "context": {"cluster": "rk", "user": "sa"}}],
        "current-context": "sa",
    }


def parse_admin_kubeconfig(text: str) -> tuple[str, bytes, bytes, bytes]:
    """(server URL, CA PEM, client cert PEM, client key PEM) from RustKube's admin.kubeconfig YAML."""
    m = re.search(r"server:\s*[\"']?(https://[^\s\"']+)", text)
    check(m is not None, "admin.kubeconfig: no server URL")
    vals = []
    for key in ("certificate-authority-data", "client-certificate-data", "client-key-data"):
        k = re.search(rf"{key}:\s*[\"']?([A-Za-z0-9+/=]+)", text)
        check(k is not None, f"admin.kubeconfig: no {key}")
        vals.append(base64.b64decode(k.group(1)))  # type: ignore[union-attr]
    return m.group(1).rstrip("/"), vals[0], vals[1], vals[2]  # type: ignore[union-attr]


def tiny_priority_level() -> dict[str, Any]:
    return {
        "apiVersion": GROUP_VERSION, "kind": "PriorityLevelConfiguration",
        "metadata": {"name": TINY_PL},
        "spec": {"type": "Limited", "limited": {
            "nominalConcurrencyShares": 1, "lendablePercent": 0, "borrowingLimitPercent": 0,
            "limitResponse": {"type": "Reject"}}},
    }


def flood_flow_schema() -> dict[str, Any]:
    return {
        "apiVersion": GROUP_VERSION, "kind": "FlowSchema",
        "metadata": {"name": FLOOD_FS},
        "spec": {
            "priorityLevelConfiguration": {"name": TINY_PL},
            "matchingPrecedence": 200,
            "distinguisherMethod": {"type": "ByUser"},
            "rules": [{
                "subjects": [{"kind": "ServiceAccount",
                              "serviceAccount": {"namespace": GATE_NS, "name": FLOOD_SA}}],
                "resourceRules": [{"verbs": ["*"], "apiGroups": ["*"], "resources": ["*"],
                                   "namespaces": ["*"], "clusterScope": True}],
                "nonResourceRules": [{"verbs": ["*"], "nonResourceURLs": ["*"]}],
            }],
        },
    }


# ---------------------------------------------------------------------------
# Live cluster plumbing
# ---------------------------------------------------------------------------


class Api:
    """Keep-alive HTTPS client authenticated by client cert, bearer token, or anonymously."""

    def __init__(self, host: str, port: int, ca: pathlib.Path, *, cert: tuple[str, str] | None = None,
                 token: str | None = None) -> None:
        self.host, self.port, self.token = host, port, token
        self.ctx = ssl.create_default_context(cafile=str(ca))
        if cert is not None:
            self.ctx.load_cert_chain(certfile=cert[0], keyfile=cert[1])
        self.conn: http.client.HTTPSConnection | None = None

    def request(self, method: str, path: str, body: Any = None, *, timeout: float = 30.0,
                content_type: str = "application/json") -> tuple[int, Any, Any]:
        headers = {"Accept": "application/json"}
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        payload = None
        if body is not None:
            payload = body if isinstance(body, bytes) else json.dumps(body).encode()
            headers["Content-Type"] = content_type
        for attempt in (0, 1):
            if self.conn is None:
                self.conn = http.client.HTTPSConnection(self.host, self.port, context=self.ctx, timeout=timeout)
            try:
                self.conn.request(method, path, body=payload, headers=headers)
                resp = self.conn.getresponse()
                raw = resp.read()
                break
            except (OSError, http.client.HTTPException):
                self.close()
                if attempt:
                    raise
        data: Any = None
        if raw:
            try:
                data = json.loads(raw)
            except ValueError:
                data = raw.decode(errors="replace")
        return resp.status, data, resp.headers

    def must(self, method: str, path: str, body: Any = None, ok: tuple[int, ...] = (200, 201),
             **kw: Any) -> Any:
        st, data, _ = self.request(method, path, body, **kw)
        check(st in ok, f"{method} {path}: HTTP {st}: {str(data)[:400]}")
        return data

    def close(self) -> None:
        if self.conn is not None:
            self.conn.close()
            self.conn = None


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Server:
    def __init__(self, binary: pathlib.Path, work: pathlib.Path) -> None:
        self.binary, self.work = binary, work
        self.data = work / "data"
        self.port, self.metrics = free_port(), free_port()
        self.proc: subprocess.Popen[bytes] | None = None
        self.starts = 0

    def start(self) -> None:
        self.starts += 1
        log_path = self.work / f"server-{self.starts}.log"
        cmd = [str(self.binary), "server", "--single-node", "--fake-runtime", "--no-proxy",
               "--data-dir", str(self.data), "--bind-addr", f"127.0.0.1:{self.port}",
               "--metrics-bind-addr", f"127.0.0.1:{self.metrics}", "--anonymous-auth=true",
               "--wal-fdatasync", "--allow-volatile-wal"]
        log(f"starting {' '.join(cmd)}")
        with open(log_path, "ab") as f:
            self.proc = subprocess.Popen(cmd, stdout=f, stderr=subprocess.STDOUT, start_new_session=True)
        kc = self.data / "admin.kubeconfig"

        def ready() -> bool:
            check(self.proc is not None and self.proc.poll() is None,
                  f"server exited early (rc={self.proc and self.proc.returncode}); see {log_path}")
            if not kc.is_file():
                return False
            api = self.admin()
            try:
                st, _, _ = api.request("GET", "/readyz", timeout=3.0)
                return st == 200
            except OSError:
                return False
            finally:
                api.close()

        wait_until("/readyz == 200", 180.0, ready)

    def admin(self) -> Api:
        server, ca, crt, key = parse_admin_kubeconfig((self.data / "admin.kubeconfig").read_text())
        tls = self.work / "tls"
        tls.mkdir(mode=0o700, exist_ok=True)
        for name, blob in (("ca.crt", ca), ("admin.crt", crt), ("admin.key", key)):
            p = tls / name
            p.write_bytes(blob)
            p.chmod(0o600)
        host, port = server.removeprefix("https://").rsplit(":", 1)
        return Api(host.strip("[]"), int(port), tls / "ca.crt", cert=(str(tls / "admin.crt"), str(tls / "admin.key")))

    def stop(self) -> None:
        if self.proc is None or self.proc.poll() is not None:
            self.proc = None
            return
        os.killpg(self.proc.pid, signal.SIGTERM)
        try:
            self.proc.wait(timeout=60)
        except subprocess.TimeoutExpired:
            os.killpg(self.proc.pid, signal.SIGKILL)
            self.proc.wait(timeout=30)
        self.proc = None


class Gate:
    def __init__(self, args: argparse.Namespace, server: Server, kubectl: pathlib.Path) -> None:
        self.args, self.server, self.kubectl = args, server, kubectl
        self.work = server.work
        self.report: dict[str, Any] = {"kubectl": KUBECTL_VERSION, "checks": []}
        self.api = server.admin()
        self.ca = self.work / "tls" / "ca.crt"
        self.url, self.ca_pem, _, _ = parse_admin_kubeconfig(
            (server.data / "admin.kubeconfig").read_text())
        self.tokens: dict[str, str] = {}

    # -- helpers ----------------------------------------------------------
    def ok(self, what: str) -> None:
        self.report["checks"].append(what)
        log(f"PASS {what}")

    def kc(self, *argv: str, kubeconfig: pathlib.Path | None = None, ok: bool = True,
           stdin: str | None = None, timeout: float = 60.0) -> subprocess.CompletedProcess[str]:
        cfg = kubeconfig or (self.server.data / "admin.kubeconfig")
        cmd = [str(self.kubectl), "--kubeconfig", str(cfg), "--cache-dir", str(self.work / "kcache"), *argv]
        res = subprocess.run(cmd, input=stdin, capture_output=True, text=True, timeout=timeout)
        if ok:
            check(res.returncode == 0, f"kubectl {' '.join(argv)} rc={res.returncode}: {res.stderr[-2000:]}")
        return res

    def kc_json(self, *argv: str, **kw: Any) -> Any:
        return json.loads(self.kc(*argv, "-o", "json", **kw).stdout)

    def stored(self) -> tuple[dict[str, dict[str, Any]], dict[str, dict[str, Any]]]:
        fs = by_name(self.kc_json("get", "flowschemas")["items"])
        pl = by_name(self.kc_json("get", "prioritylevelconfigurations")["items"])
        return fs, pl

    def uids(self, fs_name: str, pl_name: str) -> tuple[str, str]:
        fs, pl = self.stored()
        check(fs_name in fs and pl_name in pl, f"missing {fs_name}/{pl_name}")
        return fs[fs_name]["metadata"]["uid"], pl[pl_name]["metadata"]["uid"]

    def token_api(self, token: str | None) -> Api:
        return Api(self.api.host, self.api.port, self.ca, token=token)

    def token_kubeconfig(self, name: str, token: str) -> pathlib.Path:
        p = self.work / f"{name}.kubeconfig"
        p.write_text(json.dumps(sa_kubeconfig(self.url, self.ca_pem, token)))
        p.chmod(0o600)
        return p

    def mint(self, ns: str, sa: str) -> str:
        self.api.must("POST", f"/api/v1/namespaces/{ns}/serviceaccounts",
                      {"apiVersion": "v1", "kind": "ServiceAccount", "metadata": {"name": sa}}, ok=(201, 409))
        tr = self.api.must("POST", f"/api/v1/namespaces/{ns}/serviceaccounts/{sa}/token",
                           {"apiVersion": "authentication.k8s.io/v1", "kind": "TokenRequest",
                            "spec": {"expirationSeconds": 7200}})
        tok = tr.get("status", {}).get("token", "")
        check(bool(tok), f"TokenRequest for {ns}/{sa} returned no token")
        return tok

    def expect_pf(self, what: str, api: Api, path: str, fs_name: str, pl_name: str,
                  ok: tuple[int, ...] = (200,)) -> None:
        def matches() -> bool:
            want = self.uids(fs_name, pl_name)
            st, body, hdrs = api.request("GET", path)
            check(st in ok, f"{what}: GET {path} HTTP {st}: {str(body)[:300]}")
            got = header_uids(hdrs)
            check(got == want, f"{what}: PF headers {got} != stored {fs_name}/{pl_name} {want}")
            return True

        wait_until(f"{what} PF headers", 30.0, matches, interval=0.5)
        self.ok(f"PF headers {what}: GET {path} -> {fs_name}/{pl_name} UIDs equal stored")

    def expect_kubectl_pf(self, what: str, argv: list[str], url_part: str, fs_name: str, pl_name: str,
                          kubeconfig: pathlib.Path | None = None) -> None:
        want = self.uids(fs_name, pl_name)
        res = self.kc("-v=8", *argv, kubeconfig=kubeconfig)
        hits = [h for h in kubectl_pf_headers(res.stderr) if url_part in h[0]]
        check(bool(hits), f"{what}: kubectl -v=8 logged no PF headers for {url_part}: {res.stderr[-1500:]}")
        for url, fs_uid, pl_uid in hits:
            check((fs_uid, pl_uid) == want, f"{what}: kubectl saw ({fs_uid}, {pl_uid}) for {url}, stored {want}")
        self.ok(f"PF headers {what}: kubectl {KUBECTL_VERSION} {' '.join(argv)} -> {fs_name}/{pl_name}")

    # -- criterion 1 --------------------------------------------------------
    def criterion_served(self) -> None:
        versions = self.kc("api-versions").stdout.split()
        check(GROUP_VERSION in versions, f"{GROUP_VERSION} not in kubectl api-versions")
        res = self.kc("api-resources", f"--api-group={GROUP}", "-o", "name").stdout.split()
        check(sorted(res) == sorted([f"flowschemas.{GROUP}", f"prioritylevelconfigurations.{GROUP}"]),
              f"api-resources: {res}")
        disc = self.api.must("GET", f"/apis/{GROUP_VERSION}")
        kinds = {r["name"]: r for r in disc.get("resources", [])}
        for res_name in ("flowschemas", "prioritylevelconfigurations",
                         "flowschemas/status", "prioritylevelconfigurations/status"):
            check(res_name in kinds, f"discovery lacks {res_name}")
        check(kinds["flowschemas"].get("namespaced") is False, "flowschemas must be cluster-scoped")
        self.ok(f"{GROUP_VERSION} discovered by kubectl api-versions/api-resources")

        def bootstrapped() -> bool:
            fs, pl = self.stored()
            errs = verify_flow_schemas(list(fs.values())) + verify_priority_levels(list(pl.values()))
            check(not errs, "; ".join(errs))
            return True

        wait_until("bootstrap FlowSchemas/PriorityLevelConfigurations", 60.0, bootstrapped, interval=1.0)
        self.ok("11 FlowSchemas + 8 PriorityLevelConfigurations served with exact upstream v1.37.3 specs")

        fs_tab = self.kc("get", "flowschemas").stdout
        check(table_header(fs_tab) == FS_COLUMNS, f"flowschemas table header {table_header(fs_tab)}")
        check(re.search(r"^system-leader-election\s+leader-election\s+100\s+ByUser\s+\S+\s+False\s*$",
                        fs_tab, re.M) is not None, f"flowschemas table row: {fs_tab}")
        pl_tab = self.kc("get", "prioritylevelconfigurations").stdout
        check(table_header(pl_tab) == PL_COLUMNS, f"PL table header {table_header(pl_tab)}")
        check(re.search(r"^leader-election\s+Limited\s+10\s+16\s+4\s+50\s+\S+\s*$", pl_tab, re.M) is not None,
              f"PL table row: {pl_tab}")
        check(re.search(r"^exempt\s+Exempt\s+<none>\s+<none>\s+<none>\s+<none>\s+\S+\s*$", pl_tab, re.M)
              is not None, f"PL exempt row: {pl_tab}")
        self.ok("kubectl get flowschemas / prioritylevelconfigurations tables match upstream columns")
        self.kc("explain", "flowschemas.spec.distinguisherMethod")
        self.ok("kubectl explain flowschemas.spec.distinguisherMethod (OpenAPI published)")

    def admin_edits(self) -> None:
        # Mandatory objects are fixed: upstream validation rejects any spec change.
        res = self.kc("patch", "flowschema", "catch-all", "--type=merge",
                      "-p", '{"spec":{"matchingPrecedence":9999}}', ok=False)
        check(res.returncode != 0 and "must equal the fixed value" in res.stderr,
              f"mandatory catch-all edit not rejected: rc={res.returncode} {res.stderr}")
        res = self.kc("patch", "prioritylevelconfiguration", "exempt", "--type=merge",
                      "-p", '{"spec":{"exempt":{"nominalConcurrencyShares":3}}}')
        self.ok("mandatory catch-all spec edit rejected; exempt.spec.exempt tunables editable")
        # Restore so verify_priority_levels stays exact.
        self.kc("patch", "prioritylevelconfiguration", "exempt", "--type=merge",
                "-p", '{"spec":{"exempt":{"nominalConcurrencyShares":0}}}')

        # Deleting a suggested object: the bootstrap ensurer recreates it (new UID).
        old_uid = self.uids("system-nodes", "system")[0]
        self.kc("delete", "flowschema", "system-nodes")

        def recreated() -> bool:
            fs, _ = self.stored()
            return "system-nodes" in fs and fs["system-nodes"]["metadata"]["uid"] != old_uid

        wait_until("system-nodes recreation", 90.0, recreated, interval=1.0)
        self.ok("deleted suggested FlowSchema system-nodes recreated by the bootstrap ensurer")

        # Admin takes ownership of global-default: annotation false + spec edit survives.
        self.kc("annotate", "--overwrite", "flowschema", "global-default", f"{AUTOUPDATE}=false")
        patch = {"spec": {"matchingPrecedence": 9800, "rules": [{
            "subjects": [{"kind": "User", "user": {"name": NOBODY}}],
            "nonResourceRules": [{"verbs": ["*"], "nonResourceURLs": ["*"]}]}]}}
        self.kc("patch", "flowschema", "global-default", "--type=merge", "-p", json.dumps(patch))
        self.kc("annotate", "--overwrite", "flowschema", "service-accounts", f"{AUTOUPDATE}=false")
        self.kc("patch", "flowschema", "service-accounts", "--type=merge", "-p", json.dumps(
            {"spec": {"rules": patch["spec"]["rules"]}}))
        time.sleep(3.0)  # give the controller a kick-triggered maintenance pass to (not) revert
        wait_until("admin edits kept + statuses written", 30.0,
                   lambda: self.check_admin_edits_kept() is None, interval=1.0)
        self.ok("admin-owned (autoupdate-spec=false) global-default/service-accounts edits kept")

    def check_admin_edits_kept(self) -> None:
        fs, _ = self.stored()
        gd, sa = fs["global-default"], fs["service-accounts"]
        check(gd["spec"]["matchingPrecedence"] == 9800, f"global-default reverted: {gd['spec']}")
        for o in (gd, sa):
            check(o["metadata"]["annotations"].get(AUTOUPDATE) == "false", f"annotation reset: {o['metadata']}")
            check(o["spec"]["rules"][0]["subjects"] == [{"kind": "User", "user": {"name": NOBODY}}],
                  f"{o['metadata']['name']} rules reverted: {o['spec']['rules']}")
        errs = verify_flow_schemas(list(fs.values()), edited=frozenset({"global-default", "service-accounts"}))
        check(not errs, "; ".join(errs))

    # -- criterion 2 --------------------------------------------------------
    def setup_identities(self) -> None:
        self.api.must("POST", "/api/v1/namespaces", {"apiVersion": "v1", "kind": "Namespace",
                                                     "metadata": {"name": GATE_NS}}, ok=(201, 409))
        self.api.must("POST", "/apis/rbac.authorization.k8s.io/v1/namespaces/kube-system/roles", {
            "apiVersion": "rbac.authorization.k8s.io/v1", "kind": "Role", "metadata": {"name": LE_SA},
            "rules": [{"apiGroups": ["coordination.k8s.io"], "resources": ["leases"],
                       "verbs": ["get", "create", "update", "list"]}]}, ok=(201, 409))
        self.api.must("POST", "/apis/rbac.authorization.k8s.io/v1/namespaces/kube-system/rolebindings", {
            "apiVersion": "rbac.authorization.k8s.io/v1", "kind": "RoleBinding", "metadata": {"name": LE_SA},
            "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": LE_SA},
            "subjects": [{"kind": "ServiceAccount", "name": LE_SA, "namespace": "kube-system"}]}, ok=(201, 409))
        self.api.must("POST", f"/apis/rbac.authorization.k8s.io/v1/namespaces/{GATE_NS}/roles", {
            "apiVersion": "rbac.authorization.k8s.io/v1", "kind": "Role", "metadata": {"name": "apf-gate-reader"},
            "rules": [{"apiGroups": [""], "resources": ["configmaps"], "verbs": ["get", "list"]}]}, ok=(201, 409))
        self.api.must("POST", f"/apis/rbac.authorization.k8s.io/v1/namespaces/{GATE_NS}/rolebindings", {
            "apiVersion": "rbac.authorization.k8s.io/v1", "kind": "RoleBinding",
            "metadata": {"name": "apf-gate-reader"},
            "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": "apf-gate-reader"},
            "subjects": [{"kind": "ServiceAccount", "name": FLOOD_SA, "namespace": GATE_NS},
                         {"kind": "ServiceAccount", "name": CATCHALL_SA, "namespace": GATE_NS}]}, ok=(201, 409))
        self.tokens = {
            "le": self.mint("kube-system", LE_SA),
            "flood": self.mint(GATE_NS, FLOOD_SA),
            "catchall": self.mint(GATE_NS, CATCHALL_SA),
        }

    def criterion_headers(self) -> None:
        self.expect_pf("admin (system:masters)", self.api, "/api/v1/namespaces", "exempt", "exempt")
        self.expect_kubectl_pf("admin", ["get", "namespaces"], "/api/v1/namespaces", "exempt", "exempt")
        anon = self.token_api(None)
        # APF runs before authz, so the headers are present whatever the RBAC verdict.
        self.expect_pf("anonymous", anon, "/version", "global-default", "global-default", ok=(200, 403))
        anon.close()

        le_kc = self.token_kubeconfig("leader", self.tokens["le"])
        lease = {"apiVersion": "coordination.k8s.io/v1", "kind": "Lease",
                 "metadata": {"name": LEASE, "namespace": "kube-system"},
                 "spec": {"holderIdentity": "apf-gate", "leaseDurationSeconds": 15}}
        self.expect_kubectl_pf("leader-election create", ["create", "-f", str(self.write_json("lease.json", lease))],
                               "/leases", "system-leader-election", "leader-election", kubeconfig=le_kc)
        self.expect_kubectl_pf("leader-election get", ["-n", "kube-system", "get", "lease", LEASE],
                               f"/leases/{LEASE}", "system-leader-election", "leader-election", kubeconfig=le_kc)
        le = self.token_api(self.tokens["le"])
        self.expect_pf("leader-election SA", le, f"/apis/coordination.k8s.io/v1/namespaces/kube-system/leases/{LEASE}",
                       "system-leader-election", "leader-election")
        # A non-matching verb (list) from the same SA falls through to kube-system-service-accounts.
        self.expect_pf("kube-system SA list", le, "/apis/coordination.k8s.io/v1/namespaces/kube-system/leases",
                       "kube-system-service-accounts", "workload-high")
        le.close()

        # Live reload: delete + recreate changes the UID; the header follows.
        old_uid = self.uids("system-leader-election", "leader-election")[0]
        self.kc("delete", "flowschema", "system-leader-election")
        wait_until("system-leader-election recreation", 90.0,
                   lambda: self.uids("system-leader-election", "leader-election")[0] != old_uid, interval=1.0)
        le = self.token_api(self.tokens["le"])
        self.expect_pf("leader-election after recreate (live reload)", le,
                       f"/apis/coordination.k8s.io/v1/namespaces/kube-system/leases/{LEASE}",
                       "system-leader-election", "leader-election")
        le.close()

    def criterion_headers_flood_levels(self) -> None:
        """Custom level + catch-all (needs `admin_edits`, which drains global-default/service-accounts)."""
        self.kc("create", "-f", str(self.write_json("tiny-pl.json", tiny_priority_level())))
        self.kc("create", "-f", str(self.write_json("flood-fs.json", flood_flow_schema())))
        flood = self.token_api(self.tokens["flood"])
        self.expect_pf("custom FlowSchema", flood, f"/api/v1/namespaces/{GATE_NS}/configmaps", FLOOD_FS, TINY_PL)
        flood.close()
        catchall = self.token_api(self.tokens["catchall"])
        self.expect_pf("catch-all", catchall, f"/api/v1/namespaces/{GATE_NS}/configmaps", "catch-all", "catch-all")
        catchall.close()

    def write_json(self, name: str, obj: Any) -> pathlib.Path:
        p = self.work / name
        p.write_text(json.dumps(obj))
        return p

    # -- criterion 3 --------------------------------------------------------
    def seed_payload(self) -> None:
        blob = "x" * (16 * 1024)
        for i in range(self.args.configmaps):
            self.api.must("POST", f"/api/v1/namespaces/{GATE_NS}/configmaps", {
                "apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": f"payload-{i:04d}"},
                "data": {"blob": blob}}, ok=(201, 409))

    def spawn_flood(self, token: str, workers: int, seconds: float) -> list[subprocess.Popen[str]]:
        procs = []
        env = dict(os.environ, APF_GATE_TOKEN=token)
        for _ in range(workers):
            procs.append(subprocess.Popen(
                [sys.executable, str(pathlib.Path(__file__).resolve()), "--flood-worker",
                 json.dumps({"host": self.api.host, "port": self.api.port, "ca": str(self.ca),
                             "path": f"/api/v1/namespaces/{GATE_NS}/configmaps", "seconds": seconds})],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env))
        return procs

    def leader_probe(self, seconds: float, samples: list[dict[str, Any]]) -> None:
        api = self.token_api(self.tokens["le"])
        path = f"/apis/coordination.k8s.io/v1/namespaces/kube-system/leases/{LEASE}"
        deadline = time.monotonic() + seconds
        n = 0
        try:
            while time.monotonic() < deadline:
                for op in ("get", "update", "create"):
                    t0 = time.monotonic()
                    try:
                        if op == "get":
                            st, body, hdrs = api.request("GET", path)
                        elif op == "update":
                            check(isinstance(body, dict), f"lease get returned {body!r}")
                            body["spec"]["renewTime"] = time.strftime("%Y-%m-%dT%H:%M:%S.000000Z", time.gmtime())
                            body["spec"]["leaseTransitions"] = n
                            st, body, hdrs = api.request("PUT", path, body)
                        else:
                            name = f"{LEASE}-{n}"
                            st, _, hdrs = api.request(
                                "POST", "/apis/coordination.k8s.io/v1/namespaces/kube-system/leases",
                                {"apiVersion": "coordination.k8s.io/v1", "kind": "Lease",
                                 "metadata": {"name": name}, "spec": {"holderIdentity": "apf-gate"}})
                        fs, pl = header_uids(hdrs)
                        samples.append({"via": "raw", "op": op, "status": st, "fs": fs, "pl": pl,
                                        "latency": time.monotonic() - t0})
                    except Exception as e:  # noqa: BLE001 - recorded as a failed sample
                        samples.append({"via": "raw", "op": op, "error": repr(e), "latency": time.monotonic() - t0})
                        api.close()
                        body = None
                        break
                n += 1
                time.sleep(0.05)
        finally:
            api.close()

    def kubectl_leader_probe(self, seconds: float, samples: list[dict[str, Any]]) -> None:
        le_kc = self.token_kubeconfig("leader", self.tokens["le"])
        deadline = time.monotonic() + seconds
        i = 0
        while time.monotonic() < deadline:
            i += 1
            for op, argv, part in (
                ("get", ["-n", "kube-system", "get", "lease", KLEASE, "-o", "json"], f"/leases/{KLEASE}"),
                ("update", ["replace", "-f", str(self.write_json(f"le-replace-{i}.json", self.lease_doc()))],
                 f"/leases/{KLEASE}"),
            ):
                t0 = time.monotonic()
                res = self.kc("-v=8", *argv, kubeconfig=le_kc, ok=False)
                lat = time.monotonic() - t0
                hits = [h for h in kubectl_pf_headers(res.stderr) if part in h[0]]
                if res.returncode != 0 or not hits:
                    samples.append({"via": "kubectl", "op": op, "latency": lat,
                                    "error": f"rc={res.returncode} hits={hits} {res.stderr[-600:]}"})
                    continue
                for _, fs, pl in hits:
                    samples.append({"via": "kubectl", "op": op, "status": 200, "fs": fs, "pl": pl, "latency": lat})

    def lease_doc(self) -> dict[str, Any]:
        cur = self.api.must("GET", f"/apis/coordination.k8s.io/v1/namespaces/kube-system/leases/{KLEASE}")
        cur["spec"]["holderIdentity"] = "apf-gate-kubectl"
        return cur

    def criterion_starvation(self) -> None:
        self.seed_payload()
        self.api.must("POST", "/apis/coordination.k8s.io/v1/namespaces/kube-system/leases", {
            "apiVersion": "coordination.k8s.io/v1", "kind": "Lease", "metadata": {"name": KLEASE},
            "spec": {"holderIdentity": "apf-gate-kubectl"}}, ok=(201, 409))
        le_uids = self.uids("system-leader-election", "leader-election")
        tiny = self.uids(FLOOD_FS, TINY_PL)
        catch = self.uids("catch-all", "catch-all")
        secs = self.args.flood_seconds
        log(f"flooding {TINY_PL} x{self.args.flood_workers} and catch-all x{self.args.flood_workers} for {secs}s")
        tiny_p = self.spawn_flood(self.tokens["flood"], self.args.flood_workers, secs)
        catch_p = self.spawn_flood(self.tokens["catchall"], self.args.flood_workers, secs)
        time.sleep(min(2.0, secs / 4))  # let the floods ramp up before measuring leader election
        raw: list[dict[str, Any]] = []
        kub: list[dict[str, Any]] = []
        t1 = threading.Thread(target=self.leader_probe, args=(secs - 4.0, raw))
        t2 = threading.Thread(target=self.kubectl_leader_probe, args=(secs - 4.0, kub))
        t1.start()
        t2.start()
        t1.join()
        t2.join()
        floods = []
        for procs in (tiny_p, catch_p):
            res = []
            for p in procs:
                out, err = p.communicate(timeout=secs + 120)
                check(p.returncode == 0, f"flood worker rc={p.returncode}: {err[-800:]}")
                res.append(json.loads(out.strip().splitlines()[-1]))
            floods.append(merge_flood(res))
        self.report["flood_tiny"], self.report["flood_catch_all"] = floods
        errs = evaluate_flood(TINY_PL, floods[0], *tiny, must_shed=True)
        errs += evaluate_flood("catch-all", floods[1], *catch, must_shed=self.args.require_catch_all_shed)
        lat = self.args.max_leader_latency
        errs += evaluate_leader(raw, *le_uids, lat, min_samples=30)
        errs += evaluate_leader(kub, *le_uids, max(lat, 15.0), min_samples=2)
        lats = sorted(s["latency"] for s in raw if "status" in s)
        self.report["leader_election"] = {
            "raw_samples": len(raw), "kubectl_samples": len(kub),
            "raw_p50": lats[len(lats) // 2] if lats else None, "raw_max": lats[-1] if lats else None,
            "statuses": sorted({s.get("status", 0) for s in raw + kub}),
        }
        check(not errs, "starvation criterion failed: " + "; ".join(errs[:20]))
        self.ok(f"non-starvation: {len(raw)} raw + {len(kub)} kubectl leader-election calls all 2xx "
                f"(max {self.report['leader_election']['raw_max']:.3f}s) while {TINY_PL} shed "
                f"{floods[0]['codes'].get('429', 0)}/{floods[0]['requests']} and catch-all served "
                f"{floods[1]['requests']} ({floods[1]['codes'].get('429', 0)} shed)")

    # -- restart ---------------------------------------------------------------
    def restart_idempotence(self) -> None:
        before_fs, before_pl = self.stored()
        self.api.close()
        self.server.stop()
        self.server.start()
        self.api = self.server.admin()
        time.sleep(2.0)
        after_fs, after_pl = self.stored()
        for kind, before, after in (("FlowSchema", before_fs, after_fs), ("PLC", before_pl, after_pl)):
            check(set(before) == set(after), f"{kind} set changed across restart: {set(before) ^ set(after)}")
            for name, obj in before.items():
                a = after[name]["metadata"]
                b = obj["metadata"]
                check((a["uid"], a["resourceVersion"]) == (b["uid"], b["resourceVersion"]),
                      f"{kind} {name} rewritten across restart: {b['uid']}@{b['resourceVersion']} -> "
                      f"{a['uid']}@{a['resourceVersion']}")
        self.check_admin_edits_kept()
        self.ok("restart: bootstrap is idempotent (UIDs + resourceVersions unchanged, admin edits kept)")
        le = self.token_api(self.tokens["le"])
        self.expect_pf("leader-election after restart", le,
                       f"/apis/coordination.k8s.io/v1/namespaces/kube-system/leases/{LEASE}",
                       "system-leader-election", "leader-election")
        le.close()
        self.expect_pf("admin after restart", self.api, "/api/v1/namespaces", "exempt", "exempt")

    def run(self) -> dict[str, Any]:
        self.criterion_served()
        self.setup_identities()
        self.criterion_headers()
        self.admin_edits()
        self.criterion_headers_flood_levels()
        self.criterion_starvation()
        self.restart_idempotence()
        self.api.close()
        return self.report


def flood_worker(cfg_json: str) -> int:
    cfg = json.loads(cfg_json)
    api = Api(cfg["host"], int(cfg["port"]), pathlib.Path(cfg["ca"]), token=os.environ["APF_GATE_TOKEN"])
    out: dict[str, Any] = {"codes": {}, "fs": {}, "pl": {}, "rejected_missing_retry_after": 0,
                           "rejected_missing_pf": 0, "transport_errors": 0, "requests": 0}
    deadline = time.monotonic() + float(cfg["seconds"])
    while time.monotonic() < deadline:
        try:
            st, _, hdrs = api.request("GET", cfg["path"], timeout=60.0)
        except (OSError, http.client.HTTPException):
            out["transport_errors"] += 1
            api.close()
            continue
        out["requests"] += 1
        out["codes"][str(st)] = out["codes"].get(str(st), 0) + 1
        fs, pl = header_uids(hdrs)
        if fs:
            out["fs"][fs] = out["fs"].get(fs, 0) + 1
        if pl:
            out["pl"][pl] = out["pl"].get(pl, 0) + 1
        if st == 429:
            if not hdrs.get("Retry-After"):
                out["rejected_missing_retry_after"] += 1
            if not (fs and pl):
                out["rejected_missing_pf"] += 1
    api.close()
    print(json.dumps(out))
    return 0


def resolve_kubectl(args: argparse.Namespace) -> pathlib.Path:
    if args.kubectl:
        return pathlib.Path(args.kubectl).resolve()
    sys.path.insert(0, str(SKEW_DIR))
    from skewharness import install as skew_install  # noqa: PLC0415

    versions = skew_install.load_versions()
    pinned = versions["kubectl"][KUBECTL_SLOT]["version"]
    check(pinned == KUBECTL_VERSION, f"versions.json pins kubectl {pinned}, gate requires {KUBECTL_VERSION}")
    cache = pathlib.Path(args.cache_dir) if args.cache_dir else skew_install.default_cache_dir()
    return pathlib.Path(skew_install.resolve(cache, "kubectl", KUBECTL_SLOT))


def run_live(args: argparse.Namespace) -> int:
    binary = pathlib.Path(args.server_bin).resolve()
    check(binary.is_file() and os.access(binary, os.X_OK), f"server binary not executable: {binary}")
    kubectl = resolve_kubectl(args)
    ver = subprocess.run([str(kubectl), "version", "--client", "-o", "json"], capture_output=True, text=True)
    got = json.loads(ver.stdout or "{}").get("clientVersion", {}).get("gitVersion")
    check(got == KUBECTL_VERSION, f"kubectl is {got}, gate requires {KUBECTL_VERSION}")
    base = pathlib.Path(args.work_dir).resolve() if args.work_dir else None
    if base is not None:
        base.mkdir(parents=True, exist_ok=True)
    work = pathlib.Path(tempfile.mkdtemp(prefix="rk-apf-gate-", dir=base))
    server = Server(binary, work)
    t0 = time.monotonic()
    rc = 1
    try:
        server.start()
        report = Gate(args, server, kubectl).run()
        report.update({"result": "PASS", "seconds": round(time.monotonic() - t0, 1), "server_bin": str(binary)})
        rc = 0
    except GateError as e:
        report = {"result": "FAIL", "error": str(e), "work_dir": str(work)}
        log(f"FAIL {e}")
    finally:
        server.stop()
    (work / "summary.json").write_text(json.dumps(report, indent=2))
    print(json.dumps(report))
    return rc


# ---------------------------------------------------------------------------
# Self-test
# ---------------------------------------------------------------------------


def _fake_fs(name: str) -> dict[str, Any]:
    pl, prec, dist = FS_EXPECT[name]
    spec: dict[str, Any] = {"priorityLevelConfiguration": {"name": pl}, "matchingPrecedence": prec}
    if dist:
        spec["distinguisherMethod"] = {"type": dist}
    if name == "system-leader-election":
        spec["rules"] = [{"subjects": list(reversed(LE_SUBJECTS)), "resourceRules": [dict(LE_RULE)]}]
    return {"metadata": {"name": name, "uid": f"uid-{name}", "annotations": {AUTOUPDATE: "true"}},
            "spec": spec, "status": {"conditions": [{"type": "Dangling", "status": "False"}]}}


def _fake_pl(name: str) -> dict[str, Any]:
    want = PL_EXPECT[name]
    meta = {"name": name, "uid": f"uid-{name}", "annotations": {AUTOUPDATE: "true"}}
    if want is None:
        return {"metadata": meta, "spec": {"type": "Exempt",
                                           "exempt": {"nominalConcurrencyShares": 0, "lendablePercent": 0}}}
    shares, lendable, lr_type, q = want
    lr: dict[str, Any] = {"type": lr_type}
    if q:
        lr["queuing"] = {"queues": q[0], "handSize": q[1], "queueLengthLimit": q[2]}
    return {"metadata": meta, "spec": {"type": "Limited", "limited": {
        "nominalConcurrencyShares": shares, "lendablePercent": lendable, "limitResponse": lr}}}


class SelfTest(unittest.TestCase):
    def test_expectations_match_upstream_counts(self) -> None:
        self.assertEqual(len(FS_EXPECT), 11)
        self.assertEqual(len(PL_EXPECT), 8)
        self.assertTrue(set(MANDATORY_FS) <= set(FS_EXPECT))
        self.assertTrue({pl for pl, _, _ in FS_EXPECT.values()} <= set(PL_EXPECT))

    def test_verify_bootstrap_accepts_exact_and_flags_drift(self) -> None:
        fss = [_fake_fs(n) for n in FS_EXPECT]
        pls = [_fake_pl(n) for n in PL_EXPECT]
        self.assertEqual(verify_flow_schemas(fss), [])
        self.assertEqual(verify_priority_levels(pls), [])
        fss[3]["spec"]["matchingPrecedence"] = 401
        del fss[0]["metadata"]["uid"]
        fss[5]["status"]["conditions"][0]["status"] = "True"
        errs = verify_flow_schemas(fss[:-1])
        self.assertEqual(len(errs), 4, errs)
        pls[4]["spec"]["limited"]["limitResponse"]["queuing"]["handSize"] = 5
        pls[0]["spec"]["exempt"]["nominalConcurrencyShares"] = 1
        self.assertEqual(len(verify_priority_levels(pls)), 2)

    def test_edited_objects_need_false_annotation_only(self) -> None:
        fss = [_fake_fs(n) for n in FS_EXPECT]
        gd = by_name(fss)["global-default"]
        gd["spec"]["matchingPrecedence"] = 9800
        self.assertEqual(len(verify_flow_schemas(fss)), 1)
        self.assertEqual(len(verify_flow_schemas(fss, edited=frozenset({"global-default"}))), 1)
        gd["metadata"]["annotations"][AUTOUPDATE] = "false"
        self.assertEqual(verify_flow_schemas(fss, edited=frozenset({"global-default"})), [])

    def test_leader_rule_drift_detected(self) -> None:
        fss = [_fake_fs(n) for n in FS_EXPECT]
        by_name(fss)["system-leader-election"]["spec"]["rules"][0]["resourceRules"][0]["verbs"] = ["*"]
        self.assertEqual(len(verify_flow_schemas(fss)), 1)

    def test_kubectl_header_parsing_both_formats(self) -> None:
        legacy = "\n".join([
            "I1205 round_trippers.go:463] GET https://127.0.0.1:6443/api?timeout=32s",
            "I1205 round_trippers.go:574] Response Status: 200 OK in 2 milliseconds",
            "I1205 round_trippers.go:577] Response Headers:",
            "I1205 round_trippers.go:580]     X-Kubernetes-Pf-Flowschema-Uid: aaa-1",
            "I1205 round_trippers.go:580]     X-Kubernetes-Pf-Prioritylevel-Uid: bbb-1",
            "I1205 round_trippers.go:463] GET https://127.0.0.1:6443/apis/coordination.k8s.io/v1/"
            "namespaces/kube-system/leases/x",
            "I1205 round_trippers.go:577] Response Headers:",
            "I1205 round_trippers.go:580]     X-Kubernetes-Pf-Flowschema-Uid: ccc-2",
            "I1205 round_trippers.go:580]     X-Kubernetes-Pf-Prioritylevel-Uid: ddd-2",
            'I1205 request.go:1212] Response Body: {"spec":{"x":"https://example.invalid/no"}}',
        ])
        got = kubectl_pf_headers(legacy)
        self.assertEqual([g[1:] for g in got], [("aaa-1", "bbb-1"), ("ccc-2", "ddd-2")])
        self.assertTrue(got[1][0].endswith("/leases/x"))
        structured = (
            'I1205 round_trippers.go:632] "Response" verb="GET" '
            'url="https://127.0.0.1:1/apis/coordination.k8s.io/v1/namespaces/kube-system/leases/x" '
            'status="200 OK" headers=<\n'
            "\tAudit-Id: 1\n\tX-Kubernetes-Pf-Flowschema-Uid: eee\n"
            "\tX-Kubernetes-Pf-Prioritylevel-Uid: fff\n > milliseconds=1\n"
        )
        self.assertEqual([g[1:] for g in kubectl_pf_headers(structured)], [("eee", "fff")])
        self.assertEqual(kubectl_pf_headers("X-Kubernetes-Pf-Flowschema-Uid: orphan"), [])

    def test_header_uids_case_insensitive(self) -> None:
        self.assertEqual(header_uids({"X-Kubernetes-PF-FlowSchema-UID": " a ",
                                      "x-kubernetes-pf-prioritylevel-uid": "b"}), ("a", "b"))
        self.assertEqual(header_uids({}), ("", ""))

    def test_flood_evaluation(self) -> None:
        w = {"codes": {"200": 5, "429": 3}, "fs": {"f": 8}, "pl": {"p": 8}, "requests": 8,
             "rejected_missing_retry_after": 0, "rejected_missing_pf": 0, "transport_errors": 0}
        m = merge_flood([w, w])
        self.assertEqual((m["requests"], m["codes"]["429"]), (16, 6))
        self.assertEqual(evaluate_flood("t", m, "f", "p", must_shed=True), [])
        no_shed = merge_flood([dict(w, codes={"200": 8})])
        self.assertEqual(len(evaluate_flood("t", no_shed, "f", "p", must_shed=True)), 1)
        self.assertEqual(evaluate_flood("t", no_shed, "f", "p", must_shed=False), [])
        bad = merge_flood([dict(w, codes={"200": 1, "500": 7}, rejected_missing_pf=1)])
        self.assertEqual(len(evaluate_flood("t", bad, "x", "p", must_shed=True)), 4)
        self.assertEqual(evaluate_flood("t", merge_flood([]), "f", "p", must_shed=False),
                         ["t: flood issued no requests"])

    def test_leader_evaluation(self) -> None:
        good = {"via": "raw", "op": "get", "status": 200, "fs": "f", "pl": "p", "latency": 0.01}
        self.assertEqual(evaluate_leader([good] * 3, "f", "p", 1.0, 3), [])
        starved = dict(good, status=429)
        slow = dict(good, latency=9.0)
        misrouted = dict(good, fs="other")
        broken = {"via": "kubectl", "op": "update", "error": "rc=1", "latency": 0.0}
        errs = evaluate_leader([starved, slow, misrouted, broken], "f", "p", 1.0, 5)
        self.assertEqual(len(errs), 5, errs)
        self.assertTrue(any("REJECTED 429" in e for e in errs))

    def test_tables_kubeconfig_and_objects(self) -> None:
        self.assertEqual(table_header("NAME   PRIORITYLEVEL\nx y\n"), ["NAME", "PRIORITYLEVEL"])
        self.assertEqual(table_header(""), [])
        kc = sa_kubeconfig("https://127.0.0.1:1", b"PEM", "tok")
        self.assertEqual(base64.b64decode(kc["clusters"][0]["cluster"]["certificate-authority-data"]), b"PEM")
        self.assertEqual(kc["users"][0]["user"]["token"], "tok")
        yaml = ("clusters:\n- cluster:\n    certificate-authority-data: " + base64.b64encode(b"CA").decode()
                + "\n    server: https://127.0.0.1:6443\nusers:\n- user:\n    client-certificate-data: "
                + base64.b64encode(b"CRT").decode() + "\n    client-key-data: " + base64.b64encode(b"KEY").decode())
        self.assertEqual(parse_admin_kubeconfig(yaml), ("https://127.0.0.1:6443", b"CA", b"CRT", b"KEY"))
        with self.assertRaises(GateError):
            parse_admin_kubeconfig("server: https://x:1\n")
        pl = tiny_priority_level()["spec"]["limited"]
        self.assertEqual((pl["nominalConcurrencyShares"], pl["borrowingLimitPercent"], pl["limitResponse"]["type"]),
                         (1, 0, "Reject"))
        fs = flood_flow_schema()["spec"]
        self.assertLess(fs["matchingPrecedence"], FS_EXPECT["kube-system-service-accounts"][1])
        self.assertGreater(fs["matchingPrecedence"], FS_EXPECT["system-leader-election"][1])

    def test_check_and_wait_until(self) -> None:
        with self.assertRaises(GateError):
            check(False, "boom")
        calls = iter([0, 0, 7])
        self.assertEqual(wait_until("x", 5.0, lambda: next(calls), interval=0.0), 7)
        with self.assertRaises(GateError):
            wait_until("never", 0.05, lambda: False, interval=0.01)

    def test_argument_parsing(self) -> None:
        a = parse_args(["--server-bin", "/x", "--flood-seconds", "20"])
        self.assertEqual((a.server_bin, a.flood_seconds, a.self_test), ("/x", 20.0, False))
        self.assertTrue(parse_args(["--self-test"]).self_test)
        with self.assertRaises(SystemExit):
            parse_args(["--flood-seconds", "3", "--server-bin", "/x"])


def parse_args(argv: list[str]) -> argparse.Namespace:
    ap = argparse.ArgumentParser(description=(__doc__ or "rk-apf release gate").split("\n", 1)[0])
    ap.add_argument("--server-bin", help="release rustkube-server-single binary")
    ap.add_argument("--kubectl", help="kubectl binary (default: pinned slot 1.37 from the skew harness cache)")
    ap.add_argument("--cache-dir", help="kubectl skew-harness pin cache")
    ap.add_argument("--work-dir", help="parent directory for the per-run work dir")
    ap.add_argument("--flood-seconds", type=float, default=15.0)
    ap.add_argument("--flood-workers", type=int, default=24)
    ap.add_argument("--configmaps", type=int, default=200, help="16 KiB ConfigMaps listed by the flood")
    ap.add_argument("--max-leader-latency", type=float, default=2.0,
                    help="max seconds for one raw leader-election call under flood")
    ap.add_argument("--require-catch-all-shed", action="store_true",
                    help="also require 429s from catch-all (it may borrow idle seats upstream-style)")
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--flood-worker", help=argparse.SUPPRESS)
    a = ap.parse_args(argv)
    if not a.self_test and not a.flood_worker:
        if not a.server_bin:
            ap.error("--server-bin is required (or --self-test)")
        if a.flood_seconds < 8.0:
            ap.error("--flood-seconds must be >= 8")
    return a


def main(argv: list[str]) -> int:
    args = parse_args(argv)
    if args.flood_worker:
        return flood_worker(args.flood_worker)
    if args.self_test:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(SelfTest)
        res = unittest.TextTestRunner(stream=sys.stderr, verbosity=1).run(suite)
        return 0 if res.wasSuccessful() else 1
    return run_live(args)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
