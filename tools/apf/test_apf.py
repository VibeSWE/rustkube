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
import contextlib
import http.client
import json
import os
import pathlib
import re
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from typing import Any, Callable, Iterator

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


class TerminationSignal(BaseException):
    """Raised on SIGTERM/SIGINT so cleanup `finally` blocks always execute."""

    def __init__(self, signum: int) -> None:
        super().__init__(f"terminated by signal {signum}")
        self.signum = signum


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
        if dangling is None or dangling.get("status") != "False" or not dangling.get("lastTransitionTime"):
            errs.append(f"FlowSchema {name}: Dangling condition not False with lastTransitionTime: {dangling}")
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
        else:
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
        conds = {c.get("type"): c for c in (pl.get("status") or {}).get("conditions") or []}
        shared = conds.get("ConcurrencyShared")
        if shared is None or shared.get("status") != "True" or not shared.get("lastTransitionTime"):
            errs.append(
                f"PriorityLevelConfiguration {name}: ConcurrencyShared condition not True "
                f"with lastTransitionTime: {shared}"
            )
    return errs


def _find_condition(obj: dict[str, Any], cond_type: str) -> dict[str, Any] | None:
    status = obj.get("status")
    if not isinstance(status, dict):
        return None
    conds = status.get("conditions")
    if not isinstance(conds, list):
        return None
    for cond in conds:
        if isinstance(cond, dict) and cond.get("type") == cond_type:
            return cond
    return None


def verify_restart_conditions(
    before_fs: dict[str, dict[str, Any]],
    after_fs: dict[str, dict[str, Any]],
    before_pl: dict[str, dict[str, Any]],
    after_pl: dict[str, dict[str, Any]],
) -> list[str]:
    """Verifies UID, resourceVersion, and owned status condition stability across restart."""
    errs: list[str] = []
    specs = (
        ("FlowSchema", before_fs, after_fs, "Dangling", None),
        ("PLC", before_pl, after_pl, "ConcurrencyShared", "True"),
    )
    for kind, before, after, cond_type, want_status in specs:
        if set(before) != set(after):
            errs.append(f"{kind} set changed across restart: {sorted(set(before) ^ set(after))}")
            continue
        for name, obj in sorted(before.items()):
            a_obj = after[name]
            a = a_obj.get("metadata") or {}
            b = obj.get("metadata") or {}
            if (a.get("uid"), a.get("resourceVersion")) != (b.get("uid"), b.get("resourceVersion")):
                errs.append(
                    f"{kind} {name} rewritten across restart: "
                    f"{b.get('uid')}@{b.get('resourceVersion')} -> {a.get('uid')}@{a.get('resourceVersion')}"
                )
            b_cond = _find_condition(obj, cond_type)
            a_cond = _find_condition(a_obj, cond_type)
            if b_cond is None:
                errs.append(f"{kind} {name} missing {cond_type} condition before restart")
                continue
            if a_cond is None:
                errs.append(f"{kind} {name} missing {cond_type} condition after restart")
                continue
            b_st, b_t = b_cond.get("status"), b_cond.get("lastTransitionTime")
            a_st, a_t = a_cond.get("status"), a_cond.get("lastTransitionTime")
            if want_status is not None:
                if b_st != want_status:
                    errs.append(f"{kind} {name} {cond_type} before restart={b_st!r} != {want_status!r}")
                if a_st != want_status:
                    errs.append(f"{kind} {name} {cond_type} after restart={a_st!r} != {want_status!r}")
            elif b_st not in ("True", "False") or a_st not in ("True", "False"):
                errs.append(f"{kind} {name} {cond_type} invalid status: before={b_st!r} after={a_st!r}")
            if not b_t:
                errs.append(f"{kind} {name} {cond_type} missing lastTransitionTime before restart")
            if not a_t:
                errs.append(f"{kind} {name} {cond_type} missing lastTransitionTime after restart")
            if (b_st, b_t) != (a_st, a_t):
                errs.append(
                    f"{kind} {name} {cond_type} changed across restart: "
                    f"({b_st!r}, {b_t!r}) -> ({a_st!r}, {a_t!r})"
                )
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
_LEGACY_STATUS_RE = re.compile(r"Response Status:\s*(\d{3})\b")
_STRUCT_STATUS_RE = re.compile(r'\bstatus="(\d{3})\b')


def kubectl_responses(stderr: str) -> list[tuple[str, int | None, str, str]]:
    """Parses `kubectl -v=8` logs into `(url, status_code, fs_uid, pl_uid)` per HTTP response.

    Supports both the legacy (`GET <url>` / `Response Status: <NNN>` /
    `Response Headers:`) and structured (`"Response" ... url="..."
    status="<NNN> ..." headers=<...>`) client-go round-tripper formats,
    preserving every retry response (including `429` before a `200` retry).
    """
    entries: list[list[Any]] = []
    cur = -1
    for line in stderr.splitlines():
        if "Response Body" in line:
            continue
        m_url = _URL_RE.search(line)
        m_legacy = _LEGACY_STATUS_RE.search(line)
        m_struct = _STRUCT_STATUS_RE.search(line)
        status: int | None = None
        if m_legacy:
            status = int(m_legacy.group(1))
        elif m_struct:
            status = int(m_struct.group(1))
        if m_url:
            entries.append([m_url.group(1), status, "", ""])
            cur = len(entries) - 1
        elif status is not None and cur >= 0 and entries[cur][1] is None:
            entries[cur][1] = status
        for h in _HDR_RE.finditer(line):
            if cur < 0:
                continue
            slot = entries[cur]
            slot[2 if "flowschema" in h.group(1).lower() else 3] = h.group(2)
    return [
        (e[0], e[1], e[2], e[3])
        for e in entries
        if e[1] is not None or e[2] or e[3]
    ]


def kubectl_pf_headers(stderr: str) -> list[tuple[str, str, str]]:
    """Parses `kubectl -v=8` logs into `(url, fs_uid, pl_uid)` per response that carried PF headers."""
    return [(url, fs, pl) for url, _, fs, pl in kubectl_responses(stderr) if fs or pl]


def collect_kubectl_probe_samples(
    op: str,
    url_part: str,
    returncode: int,
    stderr: str,
    latency: float,
) -> list[dict[str, Any]]:
    """Extracts per-response samples (with actual HTTP statuses) from one `kubectl -v=8` call."""
    responses = kubectl_responses(stderr)
    hits = [r for r in responses if url_part in r[0]]
    rejected_other = [r for r in responses if r[1] == 429 and url_part not in r[0]]
    samples: list[dict[str, Any]] = []
    for url, status, fs, pl in hits + rejected_other:
        if status is None:
            samples.append({
                "via": "kubectl",
                "op": op,
                "latency": latency,
                "error": f"missing HTTP status for {url} in kubectl -v=8 output",
            })
        else:
            samples.append({
                "via": "kubectl",
                "op": op,
                "status": status,
                "fs": fs,
                "pl": pl,
                "latency": latency,
            })
    if returncode != 0 or not hits:
        samples.append({
            "via": "kubectl",
            "op": op,
            "latency": latency,
            "error": f"rc={returncode} hits={hits} {stderr[-600:]}",
        })
    return samples


def run_probe_threads(probes: list[tuple[str, Callable[[], None]]]) -> list[str]:
    """Runs probe callables concurrently and captures every unhandled thread exception."""
    errors: list[str] = []
    lock = threading.Lock()

    def wrapped(name: str, fn: Callable[[], None]) -> None:
        try:
            fn()
        except BaseException as exc:  # noqa: BLE001 - propagate every thread failure
            with lock:
                errors.append(f"{name} probe thread failed: {type(exc).__name__}: {exc}")

    threads = [threading.Thread(target=wrapped, args=(name, fn), name=name) for name, fn in probes]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    return errors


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


class _Deferral:
    """Process-wide state of (nested) `_signals_deferred()` sections in the main thread."""

    depth = 0
    pending: int | None = None


def signal_pending() -> bool:
    """True when a SIGTERM/SIGINT was latched by the active `_signals_deferred()` section."""
    return _Deferral.pending is not None


@contextlib.contextmanager
def _signals_deferred() -> Iterator[None]:
    """Latches SIGTERM/SIGINT for the block and re-raises the first one when the OUTERMOST section exits.

    Wrap `Popen(...)` + registration of the child (and child teardown) in this so a signal arriving right
    after `Popen` returns, or while a child is being stopped/reaped, can never unwind before the child is
    recorded for teardown / fully reaped -- and is never swallowed: on exit it is delivered to the
    `termination_handlers()` handler (raising `TerminationSignal`, or latching it during teardown). The
    handler checks `_Deferral.depth` itself, so no handler swap or signal mask is involved and spawned
    children never inherit a blocked SIGTERM.
    """
    if threading.current_thread() is not threading.main_thread():
        yield
        return
    _Deferral.depth += 1
    try:
        yield
    finally:
        _Deferral.depth -= 1
        sig = _Deferral.pending
        if _Deferral.depth == 0 and sig is not None:
            _Deferral.pending = None
            handler = signal.getsignal(sig)
            if isinstance(handler, TerminationState):
                handler.deliver(sig)


def terminate_process_group(
    proc: subprocess.Popen[Any] | None,
    *,
    term_timeout: float = 15.0,
    kill_timeout: float = 10.0,
) -> None:
    """Terminates a child session/process group (leader + descendants) and reaps it.

    Runs inside `_signals_deferred()`: a SIGTERM/SIGINT arriving while the child is
    being stopped/waited on escalates straight to SIGKILL, the child is fully reaped,
    and the signal is then re-raised (never swallowed).
    """
    if proc is None:
        return
    with _signals_deferred():
        _reap_process_group(proc, term_timeout, kill_timeout)


def _reap_process_group(proc: subprocess.Popen[Any], term_timeout: float, kill_timeout: float) -> None:
    pid = proc.pid
    try:
        if proc.poll() is None:
            try:
                os.killpg(pid, signal.SIGTERM)
            except (ProcessLookupError, PermissionError):
                pass
            deadline = time.monotonic() + term_timeout
            # A latched SIGTERM/SIGINT during shutdown escalates immediately to SIGKILL.
            while proc.poll() is None and not signal_pending():
                rem = deadline - time.monotonic()
                if rem <= 0:
                    break
                try:
                    proc.wait(timeout=min(rem, 0.25))
                except subprocess.TimeoutExpired:
                    continue
        # Always send SIGKILL to the process group so no orphan descendant survives.
        try:
            os.killpg(pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass
        if proc.poll() is None:
            try:
                proc.wait(timeout=kill_timeout)
            except subprocess.TimeoutExpired:
                pass
        if proc.poll() is None:
            try:
                proc.kill()
                proc.wait(timeout=5.0)
            except (OSError, subprocess.TimeoutExpired):
                pass
    finally:
        for pipe in (proc.stdin, proc.stdout, proc.stderr):
            if pipe is not None:
                try:
                    pipe.close()
                except OSError:
                    pass


class TerminationState:
    """State of `termination_handlers()`.

    The FIRST SIGTERM/SIGINT raises `TerminationSignal` (unwinding into `finally`
    teardown). Every later signal -- and any signal once `shielded` is set for final
    cleanup -- is latched in `latched` (never raised mid-teardown, never swallowed:
    `run_with_workdir` turns it into a CANCELLED report and exit `128 + signum`).
    """

    def __init__(self) -> None:
        self.shielded = False
        self.raised = False
        self.latched: int | None = None

    def __call__(self, signum: int, _frame: Any) -> None:
        if _Deferral.depth > 0:
            # Inside `_signals_deferred()`: latch; re-delivered when the section exits.
            if _Deferral.pending is None:
                _Deferral.pending = signum
            return
        self.deliver(signum)

    def deliver(self, signum: int) -> None:
        if self.latched is None:
            self.latched = signum
        if self.shielded or self.raised:
            return
        self.raised = True
        raise TerminationSignal(signum)


@contextlib.contextmanager
def termination_handlers() -> Iterator[TerminationState]:
    """Installs SIGTERM/SIGINT handlers raising `TerminationSignal` so `finally` runs (see `TerminationState`)."""
    state = TerminationState()
    if threading.current_thread() is not threading.main_thread():
        yield state
        return
    prev_term = signal.getsignal(signal.SIGTERM)
    prev_int = signal.getsignal(signal.SIGINT)
    signal.signal(signal.SIGTERM, state)
    signal.signal(signal.SIGINT, state)
    try:
        yield state
    finally:
        signal.signal(signal.SIGTERM, prev_term)
        signal.signal(signal.SIGINT, prev_int)


def _cancelled(signum: int) -> tuple[int, dict[str, Any]]:
    log(f"CANCELLED by signal {signum}")
    return 128 + signum, {"result": "CANCELLED", "signal": signum}


def run_with_workdir(
    base: pathlib.Path | None,
    *,
    keep_workdir: bool,
    body: Callable[[pathlib.Path], tuple[int, dict[str, Any]]],
) -> tuple[int, dict[str, Any], pathlib.Path]:
    """Runs `body(work)` with signal-safe cleanup and default removal of `work`.

    Any SIGTERM/SIGINT received during the run -- even one latched during child
    teardown or final cleanup -- yields a CANCELLED report and exit `128 + signum`.
    """
    if base is not None:
        base.mkdir(parents=True, exist_ok=True)
    work = pathlib.Path(tempfile.mkdtemp(prefix="rk-apf-gate-", dir=base))
    os.chmod(work, 0o700)
    rc = 1
    report: dict[str, Any] = {"result": "FAIL"}
    with termination_handlers() as term:
        try:
            rc, report = body(work)
        except TerminationSignal as sig:
            rc, report = _cancelled(sig.signum)
        finally:
            term.shielded = True
            if term.latched is not None and report.get("result") != "CANCELLED":
                rc, report = _cancelled(term.latched)
            if keep_workdir:
                report["work_dir"] = str(work)
                try:
                    (work / "summary.json").write_text(json.dumps(report, indent=2))
                except OSError:
                    pass
            else:
                shutil.rmtree(work, ignore_errors=False)
        if term.latched is not None and report.get("result") != "CANCELLED":
            rc, report = _cancelled(term.latched)
    return rc, report, work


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
        # `Popen` + registration are signal-deferred: a SIGTERM landing right after `Popen` returns is
        # re-raised only once `self.proc` is set, so teardown (`stop()`) always reaps the server.
        with open(log_path, "ab") as f, _signals_deferred():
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
        proc = self.proc
        self.proc = None
        terminate_process_group(proc, term_timeout=60.0, kill_timeout=30.0)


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

    def spawn_flood(
        self,
        token: str,
        workers: int,
        seconds: float,
        tracked: list[subprocess.Popen[str]],
    ) -> list[subprocess.Popen[str]]:
        procs: list[subprocess.Popen[str]] = []
        env = dict(os.environ, APF_GATE_TOKEN=token)
        for _ in range(workers):
            # Signal-deferred: a SIGTERM right after `Popen` re-raises only once the worker is tracked.
            with _signals_deferred():
                proc = subprocess.Popen(
                    [sys.executable, str(pathlib.Path(__file__).resolve()), "--flood-worker",
                     json.dumps({"host": self.api.host, "port": self.api.port, "ca": str(self.ca),
                                 "path": f"/api/v1/namespaces/{GATE_NS}/configmaps", "seconds": seconds})],
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env,
                    start_new_session=True,
                )
                tracked.append(proc)
                procs.append(proc)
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
                samples.extend(collect_kubectl_probe_samples(op, part, res.returncode, res.stderr, lat))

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
        all_procs: list[subprocess.Popen[str]] = []
        raw: list[dict[str, Any]] = []
        kub: list[dict[str, Any]] = []
        floods: list[dict[str, Any]] = []
        probe_errs: list[str] = []
        try:
            tiny_p = self.spawn_flood(self.tokens["flood"], self.args.flood_workers, secs, all_procs)
            catch_p = self.spawn_flood(self.tokens["catchall"], self.args.flood_workers, secs, all_procs)
            time.sleep(min(2.0, secs / 4))  # let the floods ramp up before measuring leader election
            probe_errs = run_probe_threads([
                ("raw-leader", lambda: self.leader_probe(secs - 4.0, raw)),
                ("kubectl-leader", lambda: self.kubectl_leader_probe(secs - 4.0, kub)),
            ])
            for procs in (tiny_p, catch_p):
                res = []
                for p in procs:
                    out, err = p.communicate(timeout=secs + 120)
                    check(p.returncode == 0, f"flood worker rc={p.returncode}: {err[-800:]}")
                    res.append(json.loads(out.strip().splitlines()[-1]))
                floods.append(merge_flood(res))
        finally:
            # Reap EVERY worker even if a signal lands mid-cleanup; it is re-raised afterwards.
            with _signals_deferred():
                for p in all_procs:
                    terminate_process_group(p, term_timeout=5.0, kill_timeout=5.0)
        self.report["flood_tiny"], self.report["flood_catch_all"] = floods
        errs = list(probe_errs)
        errs += evaluate_flood(TINY_PL, floods[0], *tiny, must_shed=True)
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
        def pre_restart_ready() -> tuple[dict[str, dict[str, Any]], dict[str, dict[str, Any]]]:
            fs, pl = self.stored()
            errs = verify_restart_conditions(fs, fs, pl, pl)
            check(not errs, "; ".join(errs))
            return fs, pl

        before_fs, before_pl = wait_until(
            "FlowSchema/PLC status conditions before restart", 15.0, pre_restart_ready, interval=0.5
        )
        self.api.close()
        self.server.stop()
        self.server.start()
        self.api = self.server.admin()
        time.sleep(2.0)
        after_fs, after_pl = self.stored()
        errs = verify_restart_conditions(before_fs, after_fs, before_pl, after_pl)
        check(not errs, "restart condition/idempotence failed: " + "; ".join(errs))
        self.check_admin_edits_kept()
        self.ok("restart: bootstrap is idempotent (UIDs + resourceVersions + Dangling/ConcurrencyShared lastTransitionTime unchanged, admin edits kept)")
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

    def _body(work: pathlib.Path) -> tuple[int, dict[str, Any]]:
        server = Server(binary, work)
        t0 = time.monotonic()
        try:
            server.start()
            report = Gate(args, server, kubectl).run()
            report.update({"result": "PASS", "seconds": round(time.monotonic() - t0, 1), "server_bin": str(binary)})
            return 0, report
        except GateError as e:
            log(f"FAIL {e}")
            return 1, {"result": "FAIL", "error": str(e)}
        finally:
            server.stop()

    rc, report, _work = run_with_workdir(base, keep_workdir=args.keep_workdir, body=_body)
    print(json.dumps(report))
    return rc


# ---------------------------------------------------------------------------
# Self-test
# ---------------------------------------------------------------------------


def _fake_fs(name: str, *, t0: str = "2026-01-01T00:00:00Z", rv: str = "10") -> dict[str, Any]:
    pl, prec, dist = FS_EXPECT[name]
    spec: dict[str, Any] = {"priorityLevelConfiguration": {"name": pl}, "matchingPrecedence": prec}
    if dist:
        spec["distinguisherMethod"] = {"type": dist}
    if name == "system-leader-election":
        spec["rules"] = [{"subjects": list(reversed(LE_SUBJECTS)), "resourceRules": [dict(LE_RULE)]}]
    return {
        "metadata": {"name": name, "uid": f"uid-{name}", "resourceVersion": rv, "annotations": {AUTOUPDATE: "true"}},
        "spec": spec,
        "status": {"conditions": [{"type": "Dangling", "status": "False", "lastTransitionTime": t0}]},
    }


def _fake_pl(name: str, *, t0: str = "2026-01-01T00:00:00Z", rv: str = "20") -> dict[str, Any]:
    want = PL_EXPECT[name]
    meta = {"name": name, "uid": f"uid-{name}", "resourceVersion": rv, "annotations": {AUTOUPDATE: "true"}}
    status = {"conditions": [{"type": "ConcurrencyShared", "status": "True", "lastTransitionTime": t0}]}
    if want is None:
        return {
            "metadata": meta,
            "spec": {"type": "Exempt", "exempt": {"nominalConcurrencyShares": 0, "lendablePercent": 0}},
            "status": status,
        }
    shares, lendable, lr_type, q = want
    lr: dict[str, Any] = {"type": lr_type}
    if q:
        lr["queuing"] = {"queues": q[0], "handSize": q[1], "queueLengthLimit": q[2]}
    return {
        "metadata": meta,
        "spec": {"type": "Limited", "limited": {
            "nominalConcurrencyShares": shares, "lendablePercent": lendable, "limitResponse": lr}},
        "status": status,
    }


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
        self.assertEqual((a.server_bin, a.flood_seconds, a.self_test, a.keep_workdir), ("/x", 20.0, False, False))
        self.assertTrue(parse_args(["--server-bin", "/x", "--keep-workdir"]).keep_workdir)
        self.assertTrue(parse_args(["--self-test"]).self_test)
        with self.assertRaises(SystemExit):
            parse_args(["--flood-seconds", "3", "--server-bin", "/x"])

    def test_verify_priority_levels_requires_concurrency_shared_and_transition_time(self) -> None:
        pls = [_fake_pl(n) for n in PL_EXPECT]
        self.assertEqual(verify_priority_levels(pls), [])
        # Absent status on exempt (must not be skipped) and on limited PLC both fail.
        no_status = [_fake_pl(n) for n in PL_EXPECT]
        del no_status[0]["status"]
        del no_status[2]["status"]
        errs = verify_priority_levels(no_status)
        self.assertEqual(len(errs), 2, errs)
        self.assertTrue(all("ConcurrencyShared" in e for e in errs))
        # Wrong status or missing lastTransitionTime fails.
        bad_cond = [_fake_pl(n) for n in PL_EXPECT]
        bad_cond[1]["status"]["conditions"][0]["status"] = "False"
        bad_cond[3]["status"]["conditions"][0]["lastTransitionTime"] = ""
        errs2 = verify_priority_levels(bad_cond)
        self.assertEqual(len(errs2), 2, errs2)

    def test_verify_restart_conditions_checks_concurrency_shared_and_transition_time(self) -> None:
        before_fs = by_name([_fake_fs(n) for n in FS_EXPECT])
        after_fs = by_name([_fake_fs(n) for n in FS_EXPECT])
        before_pl = by_name([_fake_pl(n) for n in PL_EXPECT])
        after_pl = by_name([_fake_pl(n) for n in PL_EXPECT])
        self.assertEqual(verify_restart_conditions(before_fs, after_fs, before_pl, after_pl), [])

        # Missing PLC status fails even if UID and resourceVersion match.
        no_pl_status_before = by_name([_fake_pl(n) for n in PL_EXPECT])
        no_pl_status_after = by_name([_fake_pl(n) for n in PL_EXPECT])
        del no_pl_status_before["leader-election"]["status"]
        del no_pl_status_after["leader-election"]["status"]
        errs = verify_restart_conditions(before_fs, after_fs, no_pl_status_before, no_pl_status_after)
        self.assertTrue(any("ConcurrencyShared" in e for e in errs), errs)

        # Changed lastTransitionTime across restart fails.
        shifted_pl = by_name([_fake_pl(n) for n in PL_EXPECT])
        shifted_pl["leader-election"]["status"]["conditions"][0]["lastTransitionTime"] = "2026-01-01T00:05:00Z"
        errs2 = verify_restart_conditions(before_fs, after_fs, before_pl, shifted_pl)
        self.assertTrue(any("changed across restart" in e for e in errs2), errs2)

    def test_kubectl_429_then_200_retry_fails_non_starvation(self) -> None:
        url = "https://127.0.0.1:6443/apis/coordination.k8s.io/v1/namespaces/kube-system/leases/apf-gate-le-kubectl"
        legacy_retry = "\n".join([
            f"I1205 round_trippers.go:463] GET {url}",
            "I1205 round_trippers.go:574] Response Status: 429 Too Many Requests in 2 milliseconds",
            "I1205 round_trippers.go:577] Response Headers:",
            "I1205 round_trippers.go:580]     X-Kubernetes-Pf-Flowschema-Uid: fs-le",
            "I1205 round_trippers.go:580]     X-Kubernetes-Pf-Prioritylevel-Uid: pl-le",
            f"I1205 round_trippers.go:463] GET {url}",
            "I1205 round_trippers.go:574] Response Status: 200 OK in 3 milliseconds",
            "I1205 round_trippers.go:577] Response Headers:",
            "I1205 round_trippers.go:580]     X-Kubernetes-Pf-Flowschema-Uid: fs-le",
            "I1205 round_trippers.go:580]     X-Kubernetes-Pf-Prioritylevel-Uid: pl-le",
        ])
        samples_legacy = collect_kubectl_probe_samples("get", "/leases/apf-gate-le-kubectl", 0, legacy_retry, 0.2)
        self.assertEqual([s["status"] for s in samples_legacy], [429, 200])
        errs_legacy = evaluate_leader(samples_legacy, "fs-le", "pl-le", 5.0, min_samples=1)
        self.assertTrue(any("REJECTED 429" in e for e in errs_legacy), errs_legacy)

        structured_retry = (
            f'I1205 round_trippers.go:632] "Response" verb="PUT" url="{url}" '
            'status="429 Too Many Requests" headers=<\n'
            "\tX-Kubernetes-Pf-Flowschema-Uid: fs-le\n"
            "\tX-Kubernetes-Pf-Prioritylevel-Uid: pl-le\n > milliseconds=2\n"
            f'I1205 round_trippers.go:632] "Response" verb="PUT" url="{url}" '
            'status="200 OK" headers=<\n'
            "\tX-Kubernetes-Pf-Flowschema-Uid: fs-le\n"
            "\tX-Kubernetes-Pf-Prioritylevel-Uid: pl-le\n > milliseconds=3\n"
        )
        samples_struct = collect_kubectl_probe_samples("update", "/leases/apf-gate-le-kubectl", 0, structured_retry, 0.2)
        self.assertEqual([s["status"] for s in samples_struct], [429, 200])
        errs_struct = evaluate_leader(samples_struct, "fs-le", "pl-le", 5.0, min_samples=1)
        self.assertTrue(any("REJECTED 429" in e for e in errs_struct), errs_struct)

        # Missing HTTP status in kubectl logs must fail rather than default to 200.
        no_status = "\n".join([
            f"I1205 round_trippers.go:463] GET {url}",
            "I1205 round_trippers.go:580]     X-Kubernetes-Pf-Flowschema-Uid: fs-le",
            "I1205 round_trippers.go:580]     X-Kubernetes-Pf-Prioritylevel-Uid: pl-le",
        ])
        samples_missing = collect_kubectl_probe_samples("get", "/leases/apf-gate-le-kubectl", 0, no_status, 0.1)
        errs_missing = evaluate_leader(samples_missing, "fs-le", "pl-le", 5.0, min_samples=1)
        self.assertTrue(any("missing HTTP status" in e for e in errs_missing), errs_missing)

    def test_probe_thread_exception_fails_gate_even_after_enough_samples(self) -> None:
        samples: list[dict[str, Any]] = []

        def crashing_probe() -> None:
            for _ in range(5):
                samples.append({"via": "kubectl", "op": "get", "status": 200, "fs": "f", "pl": "p", "latency": 0.01})
            raise RuntimeError("lease_doc transport boom")

        probe_errs = run_probe_threads([("kubectl-leader", crashing_probe)])
        # Even though `evaluate_leader` alone would pass on the 5 collected samples,
        # `probe_errs` captures the thread exception so the gate fails.
        self.assertEqual(evaluate_leader(samples, "f", "p", 1.0, min_samples=2), [])
        self.assertEqual(len(probe_errs), 1, probe_errs)
        self.assertIn("RuntimeError: lease_doc transport boom", probe_errs[0])

    def test_default_run_removes_workdir_and_keep_workdir_retains_it(self) -> None:
        def _ok_body(work: pathlib.Path) -> tuple[int, dict[str, Any]]:
            (work / "admin.kubeconfig").write_text("secret-key")
            return 0, {"result": "PASS"}

        rc, rep, work_ok = run_with_workdir(None, keep_workdir=False, body=_ok_body)
        self.assertEqual((rc, rep["result"]), (0, "PASS"))
        self.assertFalse(work_ok.exists(), f"default run must remove workdir {work_ok}")

        def _fail_body(work: pathlib.Path) -> tuple[int, dict[str, Any]]:
            (work / "admin.kubeconfig").write_text("secret-key")
            return 1, {"result": "FAIL", "error": "boom"}

        rc_f, rep_f, work_fail = run_with_workdir(None, keep_workdir=False, body=_fail_body)
        self.assertEqual((rc_f, rep_f["result"]), (1, "FAIL"))
        self.assertFalse(work_fail.exists(), f"failed default run must remove workdir {work_fail}")

        rc_k, rep_k, work_kept = run_with_workdir(None, keep_workdir=True, body=_ok_body)
        try:
            self.assertEqual(rc_k, 0)
            self.assertEqual(rep_k.get("work_dir"), str(work_kept))
            self.assertTrue(work_kept.is_dir())
            self.assertTrue((work_kept / "summary.json").is_file())
        finally:
            shutil.rmtree(work_kept, ignore_errors=True)

    def test_sigterm_cleans_up_child_process_group_and_workdir(self) -> None:
        script_path = pathlib.Path(__file__).resolve()
        ready_fd, ready_file = tempfile.mkstemp(prefix="rk-apf-sigterm-ready-")
        os.close(ready_fd)
        ready_path = pathlib.Path(ready_file)
        child_script = "\n".join([
            "import json, pathlib, subprocess, sys, time",
            f"sys.path.insert(0, {str(script_path.parent)!r})",
            "import test_apf",
            "def body(work):",
            "    (work / 'admin.kubeconfig').write_text('secret')",
            "    gc_script = (",
            "        'import subprocess, sys, time\\n'",
            "        'p = subprocess.Popen([sys.executable, \"-B\", \"-c\", \"import time; time.sleep(60)\"])\\n'",
            "        'print(p.pid, flush=True)\\n'",
            "        'time.sleep(60)\\n'",
            "    )",
            "    proc = subprocess.Popen(",
            "        [sys.executable, '-B', '-c', gc_script],",
            "        stdout=subprocess.PIPE, text=True, start_new_session=True,",
            "    )",
            "    try:",
            "        gc_pid = int(proc.stdout.readline().strip())",
            f"        pathlib.Path({str(ready_path)!r}).write_text(",
            "            json.dumps({'work': str(work), 'child': proc.pid, 'grandchild': gc_pid})",
            "        )",
            "        time.sleep(60)",
            "        return 0, {'result': 'PASS'}",
            "    finally:",
            "        test_apf.terminate_process_group(proc, term_timeout=2.0, kill_timeout=2.0)",
            "rc, _, _ = test_apf.run_with_workdir(None, keep_workdir=False, body=body)",
            "sys.exit(rc)",
        ])
        harness = subprocess.Popen(
            [sys.executable, "-B", "-c", child_script],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        info: dict[str, Any] = {}
        try:
            def _ready() -> dict[str, Any] | None:
                if harness.poll() is not None:
                    _, err = harness.communicate(timeout=2.0)
                    raise GateError(f"harness exited early rc={harness.returncode}: {err}")
                raw = ready_path.read_text().strip()
                return json.loads(raw) if raw else None

            info = wait_until("sigterm test harness ready", 10.0, _ready, interval=0.05)
            harness.send_signal(signal.SIGTERM)
            _, stderr = harness.communicate(timeout=10.0)
            self.assertEqual(harness.returncode, 128 + signal.SIGTERM, stderr)
            work_path = pathlib.Path(info["work"])
            self.assertFalse(work_path.exists(), f"SIGTERM must remove workdir {work_path}")

            def _pid_dead(pid: int) -> bool:
                try:
                    os.kill(pid, 0)
                    return False
                except ProcessLookupError:
                    return True

            self.assertTrue(
                wait_until("child pg leader dead", 5.0, lambda: _pid_dead(info["child"]), interval=0.05)
            )
            self.assertTrue(
                wait_until("grandchild in pg dead", 5.0, lambda: _pid_dead(info["grandchild"]), interval=0.05)
            )
        finally:
            ready_path.unlink(missing_ok=True)
            if harness.poll() is None:
                harness.kill()
                harness.wait(timeout=5.0)
            for key in ("child", "grandchild"):
                pid = info.get(key)
                if isinstance(pid, int):
                    try:
                        os.kill(pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
            if isinstance(info.get("work"), str):
                shutil.rmtree(info["work"], ignore_errors=True)

    def test_flood_workers_reaped_on_failure(self) -> None:
        procs: list[subprocess.Popen[str]] = []
        try:
            for _ in range(2):
                procs.append(subprocess.Popen(
                    [sys.executable, "-c", "import time; time.sleep(60)"],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    start_new_session=True,
                ))
            raise GateError("simulated failure before communicate")
        except GateError:
            for p in procs:
                terminate_process_group(p, term_timeout=2.0, kill_timeout=2.0)
        for p in procs:
            self.assertIsNotNone(p.poll(), "worker must be reaped after failure")

    # -- signal deferral / propagation (Astra R2 P1 #2, #3) -----------------
    def _run_signal_harness(self, body: str, timeout: float = 40.0) -> tuple[int, str, list[int], list[str]]:
        """Runs `body` (defining `body(work)`) under `run_with_workdir` in a child interpreter.

        Returns `(rc, stderr, recorded child pids, recorded markers)`; every child the
        harness spawns is recorded (pid == pgid, `start_new_session=True`).
        """
        fd, pids_file = tempfile.mkstemp(prefix="rk-apf-sig-pids-")
        os.close(fd)
        pids_path = pathlib.Path(pids_file)
        preamble = "\n".join([
            "import os, pathlib, signal, subprocess, sys, threading, time, types",
            f"sys.path.insert(0, {str(pathlib.Path(__file__).resolve().parent)!r})",
            "import test_apf",
            f"PIDS = pathlib.Path({pids_file!r})",
            "REAL_POPEN = subprocess.Popen",
            "def record(line):",
            "    with PIDS.open('a') as f:",
            "        f.write(f'{line}\\n')",
            "def sleeper(kw, code='import time; time.sleep(60)'):",
            "    p = REAL_POPEN([sys.executable, '-B', '-c', code], **kw)",
            "    record(p.pid)",
            "    return p",
            "class FakeApi:",
            "    host, port = '127.0.0.1', 9",
            "    def must(self, *_a, **_k):",
            "        return {}",
            "    def close(self):",
            "        pass",
        ])
        tail = "rc, _, _ = test_apf.run_with_workdir(None, keep_workdir=False, body=body)\nsys.exit(rc)\n"
        harness = subprocess.Popen(
            [sys.executable, "-B", "-c", f"{preamble}\n{body}\n{tail}"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        try:
            _, stderr = harness.communicate(timeout=timeout)
        finally:
            if harness.poll() is None:
                harness.kill()
                harness.wait(timeout=5.0)
            lines = pids_path.read_text().split()
            pids_path.unlink(missing_ok=True)
        pids = [int(x) for x in lines if x.isdigit()]
        return harness.returncode, stderr, pids, [x for x in lines if not x.isdigit()]

    def _assert_groups_reaped(self, pids: list[int]) -> None:
        def _gone(pgid: int) -> bool:
            try:
                os.killpg(pgid, 0)
            except ProcessLookupError:
                return True
            except PermissionError:
                return False
            return False

        leaked: list[int] = []
        try:
            for pid in pids:
                deadline = time.monotonic() + 5.0
                while not _gone(pid) and time.monotonic() < deadline:
                    time.sleep(0.05)
                if not _gone(pid):
                    leaked.append(pid)
            self.assertEqual(leaked, [], f"leaked child process groups {leaked}")
        finally:
            for pid in pids:
                try:
                    os.killpg(pid, signal.SIGKILL)
                except (ProcessLookupError, PermissionError):
                    pass

    def test_sigterm_right_after_server_popen_never_orphans_server(self) -> None:
        body = "\n".join([
            "def popen(_args, **kw):",
            "    p = sleeper(kw)",
            "    signal.raise_signal(signal.SIGTERM)  # delivered before Popen returns to the caller",
            "    return p",
            "subprocess.Popen = popen",
            "def body(work):",
            "    server = test_apf.Server(pathlib.Path(sys.executable), work)",
            "    try:",
            "        server.start()",
            "        return 0, {'result': 'PASS'}",
            "    finally:",
            "        server.stop()",
        ])
        rc, stderr, pids, markers = self._run_signal_harness(body)
        self.assertEqual(len(pids), 1, stderr)
        self._assert_groups_reaped(pids)
        self.assertEqual(rc, 128 + signal.SIGTERM, stderr)
        self.assertEqual(markers, [], stderr)

    def test_sigterm_right_after_flood_worker_popen_never_orphans_worker(self) -> None:
        body = "\n".join([
            "calls = [0]",
            "def popen(_args, **kw):",
            "    p = sleeper(kw)",
            "    calls[0] += 1",
            "    if calls[0] == 2:",
            "        signal.raise_signal(signal.SIGTERM)  # 1st worker tracked, 2nd just spawned",
            "    return p",
            "subprocess.Popen = popen",
            "def body(work):",
            "    gate = test_apf.Gate.__new__(test_apf.Gate)",
            "    gate.args = types.SimpleNamespace(flood_seconds=30.0, flood_workers=2,",
            "                                      max_leader_latency=2.0, require_catch_all_shed=False)",
            "    gate.api, gate.ca, gate.report = FakeApi(), work / 'ca.crt', {'checks': []}",
            "    gate.tokens = {'flood': 't', 'catchall': 't', 'le': 't'}",
            "    gate.seed_payload = lambda: None",
            "    gate.uids = lambda fs, pl: (f'fs-{fs}', f'pl-{pl}')",
            "    gate.criterion_starvation()",
            "    return 0, {'result': 'PASS'}",
        ])
        rc, stderr, pids, markers = self._run_signal_harness(body)
        self.assertEqual(len(pids), 2, stderr)
        self._assert_groups_reaped(pids)
        self.assertEqual(rc, 128 + signal.SIGTERM, stderr)
        self.assertEqual(markers, [], stderr)

    def test_sigterm_during_server_stop_propagates_and_never_restarts(self) -> None:
        body = "\n".join([
            "def popen(_args, **_kw):",
            "    record('SECOND_SERVER_STARTED')",
            "    raise test_apf.GateError('second server started after cancellation')",
            "subprocess.Popen = popen",
            "def body(work):",
            "    server = test_apf.Server(pathlib.Path(sys.executable), work)",
            "    code = ('import signal, time; signal.signal(signal.SIGTERM, signal.SIG_IGN); '",
            "            'print(\"ready\", flush=True); time.sleep(60)')",
            "    first = sleeper({'stdout': subprocess.PIPE, 'text': True, 'start_new_session': True}, code)",
            "    first.stdout.readline()",
            "    server.proc = first",
            "    gate = test_apf.Gate.__new__(test_apf.Gate)",
            "    gate.server, gate.api, gate.report = server, FakeApi(), {'checks': []}",
            "    gate.stored = lambda: ({}, {})",
            "    # SIGTERM lands while stop() waits on the SIGTERM-ignoring server.",
            "    threading.Timer(0.5, os.kill, (os.getpid(), signal.SIGTERM)).start()",
            "    try:",
            "        gate.restart_idempotence()",
            "        return 0, {'result': 'PASS'}",
            "    except test_apf.GateError as e:",
            "        return 1, {'result': 'FAIL', 'error': str(e)}",
            "    finally:",
            "        server.stop()",
        ])
        t0 = time.monotonic()
        rc, stderr, pids, markers = self._run_signal_harness(body)
        self.assertEqual(len(pids), 1, stderr)
        self._assert_groups_reaped(pids)
        self.assertEqual(markers, [], f"server restarted after cancellation: {stderr}")
        self.assertEqual(rc, 128 + signal.SIGTERM, stderr)
        self.assertLess(time.monotonic() - t0, 30.0, "signal during stop() must escalate, not wait 60s")

    # -- criterion_starvation offline (Astra R2 P1 #4) ------------------------
    def _starvation_gate(
        self, worker_codes: list[str], *, probe_error: bool,
    ) -> tuple[Gate, list[subprocess.Popen[str]]]:
        gate = Gate.__new__(Gate)
        gate.args = argparse.Namespace(flood_seconds=0.4, flood_workers=2, max_leader_latency=2.0,
                                       require_catch_all_shed=False)
        gate.report = {"checks": []}
        gate.tokens = {"flood": "t", "catchall": "t", "le": "t"}
        class _Api:
            def must(self, *_a: Any, **_k: Any) -> dict[str, Any]:
                return {}

        gate.api = _Api()  # type: ignore[assignment]
        gate.seed_payload = lambda: None  # type: ignore[method-assign]
        gate.uids = lambda fs, pl: (f"fs-{fs}", f"pl-{pl}")  # type: ignore[method-assign]
        spawned: list[subprocess.Popen[str]] = []
        codes = iter(worker_codes)

        def spawn(_token: str, workers: int, _seconds: float,
                  tracked: list[subprocess.Popen[str]]) -> list[subprocess.Popen[str]]:
            procs: list[subprocess.Popen[str]] = []
            for _ in range(workers):
                p = subprocess.Popen([sys.executable, "-B", "-c", next(codes)], stdout=subprocess.PIPE,
                                     stderr=subprocess.PIPE, text=True, start_new_session=True)
                tracked.append(p)
                procs.append(p)
                spawned.append(p)
            return procs

        le = ("fs-system-leader-election", "pl-leader-election")

        def raw_probe(_seconds: float, samples: list[dict[str, Any]]) -> None:
            samples.extend({"via": "raw", "op": "get", "status": 200, "fs": le[0], "pl": le[1],
                            "latency": 0.01} for _ in range(30))
            if probe_error:
                raise RuntimeError("raw probe transport boom")

        def kubectl_probe(_seconds: float, samples: list[dict[str, Any]]) -> None:
            samples.extend({"via": "kubectl", "op": "get", "status": 200, "fs": le[0], "pl": le[1],
                            "latency": 0.01} for _ in range(2))

        gate.spawn_flood = spawn  # type: ignore[method-assign]
        gate.leader_probe = raw_probe  # type: ignore[method-assign]
        gate.kubectl_leader_probe = kubectl_probe  # type: ignore[method-assign]
        return gate, spawned

    @staticmethod
    def _flood_worker_code(fs: str, pl: str, codes: dict[str, int]) -> str:
        n = sum(codes.values())
        res = {"codes": codes, "fs": {fs: n}, "pl": {pl: n}, "rejected_missing_retry_after": 0,
               "rejected_missing_pf": 0, "transport_errors": 0, "requests": n}
        return f"import sys; sys.stdout.write({json.dumps(res)!r} + '\\n')"

    def _good_worker_codes(self) -> list[str]:
        tiny = self._flood_worker_code(f"fs-{FLOOD_FS}", f"pl-{TINY_PL}", {"200": 5, "429": 3})
        catch = self._flood_worker_code("fs-catch-all", "pl-catch-all", {"200": 8})
        return [tiny, tiny, catch, catch]

    def _assert_all_reaped(self, procs: list[subprocess.Popen[str]]) -> None:
        try:
            alive = [p.pid for p in procs if p.poll() is None]
            self.assertEqual(alive, [], "criterion_starvation returned with live flood workers")
        finally:
            for p in procs:
                if p.poll() is None:
                    p.kill()
                    p.wait(timeout=5.0)
                for pipe in (p.stdout, p.stderr):
                    if pipe is not None:
                        pipe.close()

    def test_starvation_probe_error_fails_verdict(self) -> None:
        gate_ok, procs_ok = self._starvation_gate(self._good_worker_codes(), probe_error=False)
        try:
            gate_ok.criterion_starvation()  # control: identical inputs without the probe error PASS
        finally:
            self._assert_all_reaped(procs_ok)
        self.assertEqual(len(procs_ok), 4)
        self.assertEqual(gate_ok.report["leader_election"]["raw_samples"], 30)

        gate, procs = self._starvation_gate(self._good_worker_codes(), probe_error=True)
        try:
            with self.assertRaises(GateError) as cm:
                gate.criterion_starvation()
        finally:
            self._assert_all_reaped(procs)
        self.assertIn("raw-leader probe thread failed: RuntimeError: raw probe transport boom", str(cm.exception))

    def test_starvation_reaps_every_flood_worker_on_failure(self) -> None:
        hang = "import time; time.sleep(60)"
        gate, procs = self._starvation_gate(["import sys; sys.exit(1)", hang, hang, hang], probe_error=False)
        try:
            with self.assertRaises(GateError) as cm:
                gate.criterion_starvation()
            self.assertIn("flood worker rc=1", str(cm.exception))
            self.assertEqual(len(procs), 4)
        finally:
            self._assert_all_reaped(procs)


def parse_args(argv: list[str]) -> argparse.Namespace:
    ap = argparse.ArgumentParser(description=(__doc__ or "rk-apf release gate").split("\n", 1)[0])
    ap.add_argument("--server-bin", help="release rustkube-server-single binary")
    ap.add_argument("--kubectl", help="kubectl binary (default: pinned slot 1.37 from the skew harness cache)")
    ap.add_argument("--cache-dir", help="kubectl skew-harness pin cache")
    ap.add_argument("--work-dir", help="parent directory for the per-run work dir")
    ap.add_argument("--keep-workdir", action="store_true",
                    help="retain the per-run temporary directory (data store, credentials, summary.json)")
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
