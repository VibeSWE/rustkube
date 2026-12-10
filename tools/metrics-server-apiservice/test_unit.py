#!/usr/bin/env python3
"""Offline unit tests for tools/metrics-server-apiservice/test_metrics_server_apiservice.py.

No network, no cluster, no host state: the gate runs end to end against an
in-memory fake API server (`FakeCluster`, literal paths, independent of the
harness constants) driven by a fake clock. Safe under -O and -OO. The
`MUTATIONS` table at the bottom is also run by `mutation_check.py`.
"""

from __future__ import annotations

import ast
import base64
import contextlib
import copy
import errno
import hashlib
import io
import json
import os
import pathlib
import signal
import stat
import subprocess
import sys
import tempfile
import types
import unittest
from typing import Any, Callable
from unittest import mock

HERE = pathlib.Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import test_metrics_server_apiservice as h  # noqa: E402

HARNESS = HERE / "test_metrics_server_apiservice.py"
HARNESS_SRC = HARNESS.read_text(encoding="utf-8")
AUDIT_RS = HERE.parents[1] / "crates" / "rustkube-server-single" / "src" / "audit.rs"
CLI_RS = HERE.parents[1] / "crates" / "rustkube-server-single" / "src" / "cli.rs"

RUN = "ab" * 12
NODE = "node-a"
GNS = "rk-metrics-server-gate-" + RUN
READER = f"system:serviceaccount:{GNS}:metrics-reader"
DENIED = f"system:serviceaccount:{GNS}:metrics-denied"
SCOPED = f"system:serviceaccount:{GNS}:metrics-scoped"
APISVC = "/apis/apiregistration.k8s.io/v1/apiservices/v1beta1.metrics.k8s.io"
MGV = "/apis/metrics.k8s.io/v1beta1"
DEPLOY = "/apis/apps/v1/namespaces/kube-system/deployments/metrics-server"
SCALE = DEPLOY + "/scale"
SERVICE = "/api/v1/namespaces/kube-system/services/metrics-server"
PODS_Q = "/api/v1/namespaces/kube-system/pods?labelSelector=k8s-app%3Dmetrics-server"
AUTH = "/api/v1/namespaces/kube-system/configmaps/extension-apiserver-authentication"
CRB_READER = f"/apis/rbac.authorization.k8s.io/v1/clusterrolebindings/{GNS}:metrics-reader"
RB_SCOPED = f"/apis/rbac.authorization.k8s.io/v1/namespaces/kube-system/rolebindings/{GNS}:metrics-scoped"
GATE_NS_PATH = f"/api/v1/namespaces/{GNS}"
SAR = "/apis/authorization.k8s.io/v1/subjectaccessreviews"
RUNKEY = "rk-metrics-server-run-id"
LIST_PLURALS = ("serviceaccounts", "configmaps", "secrets", "services", "pods", "persistentvolumeclaims", "deployments", "roles", "rolebindings", "jobs", "widgets", "gadgets")
MS_SA = "system:serviceaccount:kube-system:metrics-server"
NATIVE_LABELS = {"kube-aggregator.kubernetes.io/automanaged": "onstart", "example.com/owner": "TOPSECRET-OWNER-LABEL"}
NATIVE_ANNOTATIONS = {"example.com/private-note": "TOPSECRET-NATIVE-ANNOTATION"}
NATIVE_SPEC = {"group": "metrics.k8s.io", "version": "v1beta1", "groupPriorityMinimum": 100, "versionPriority": 100}
PREREQ = (
    "/apis/rbac.authorization.k8s.io/v1/namespaces/kube-system/roles/extension-apiserver-authentication-reader",
    "/apis/rbac.authorization.k8s.io/v1/clusterroles/system:auth-delegator",
)
PIN_IMAGE = "registry.k8s.io/metrics-server/metrics-server:v0.9.1@sha256:9b0ba1926e1d3089673f45461c3c1416109dea33b3ba3434048defd380df329b"
RUSTKUBE_VERSION = {"major": "1", "minor": "37", "gitVersion": "v1.37.3", "gitCommit": "rustkube", "compiler": "rustc", "platform": "linux/amd64"}
K3S_VERSION = {"major": "1", "minor": "33", "gitVersion": "v1.33.4+k3s1", "gitCommit": "0123abcd", "compiler": "gc", "platform": "linux/amd64"}
WALL0 = 1_800_000_000  # 2027-01-15


# ---------------------------------------------------------------------------
# DER / PEM builders
# ---------------------------------------------------------------------------


def der(tag: int, content: bytes) -> bytes:
    n = len(content)
    if n < 0x80:
        ln = bytes([n])
    else:
        b = n.to_bytes((n.bit_length() + 7) // 8, "big")
        ln = bytes([0x80 | len(b)]) + b
    return bytes([tag]) + ln + content


def seq(*parts: bytes) -> bytes:
    return der(0x30, b"".join(parts))


def make_cert(ca: bool = True, not_before: str = "200101000000Z", not_after: str = "491231235959Z", with_ext: bool = True) -> bytes:
    alg = seq(der(0x06, bytes.fromhex("2a864886f70d01010b")), der(0x05, b""))
    name = seq(der(0x31, seq(der(0x06, bytes.fromhex("550403")), der(0x0C, b"unit-ca"))))
    validity = seq(der(0x17, not_before.encode()), der(0x17, not_after.encode()))
    spki = seq(alg, der(0x03, b"\x00" + b"\x01" * 16))
    bc = seq(der(0x01, b"\xff")) if ca else seq()
    ext = seq(der(0x06, bytes.fromhex("551d13")), der(0x01, b"\xff"), der(0x04, bc))
    parts = [der(0xA0, der(0x02, b"\x02")), der(0x02, b"\x01"), alg, name, validity, name, spki]
    if with_ext:
        parts.append(der(0xA3, seq(ext)))
    return seq(seq(*parts), alg, der(0x03, b"\x00" + b"\x02" * 16))


def pem(d: bytes) -> str:
    b64 = base64.b64encode(d).decode()
    return "-----BEGIN CERTIFICATE-----\n" + "\n".join(b64[i : i + 64] for i in range(0, len(b64), 64)) + "\n-----END CERTIFICATE-----\n"


def mountinfo_line(mp: bytes, n: int = 30) -> bytes:
    return b"%d 1 0:5 / %s rw,relatime shared:1 - tmpfs tmpfs rw\n" % (n, mp)


def good_auth_cm() -> dict[str, Any]:
    return {
        "kind": "ConfigMap",
        "metadata": {"name": "extension-apiserver-authentication", "namespace": "kube-system"},
        "data": {
            "client-ca-file": pem(make_cert()),
            "requestheader-client-ca-file": pem(make_cert()) + pem(make_cert()),
            "requestheader-allowed-names": '["front-proxy-client"]',
            "requestheader-username-headers": '["X-Remote-User"]',
            "requestheader-group-headers": '["X-Remote-Group"]',
            "requestheader-extra-headers-prefix": '["X-Remote-Extra-"]',
            "requestheader-uid-headers": '["X-Remote-Uid"]',
        },
    }


# ---------------------------------------------------------------------------
# Fake clock + fake API server
# ---------------------------------------------------------------------------


class FakeClock:
    def __init__(self) -> None:
        self.t = 0.0

    def monotonic(self) -> float:
        return self.t

    def sleep(self, s: float) -> None:
        self.t += s

    def wall(self) -> float:
        return WALL0 + self.t


def status(code: int, reason: str, message: str = "") -> dict[str, Any]:
    return {"kind": "Status", "apiVersion": "v1", "status": "Failure", "code": code, "reason": reason, "message": message}


def sa_groups(user: str) -> list[str]:
    """The groups the shipped server authenticates `user` with
    (`rk-client-api` `identity.rs` for a service-account token)."""
    if user.startswith("system:serviceaccount:"):
        return ["system:serviceaccounts", f"system:serviceaccounts:{user.split(':')[2]}", "system:authenticated"]
    return ["system:authenticated"]


def audit_line(seq: int, user: str, verb: str, group: str, resource: str, ns: str, decision: str, code: int, review: dict[str, Any] | None = None) -> dict[str, Any]:
    """One record in the exact shape `audit.rs` `AuditRecord::to_json_line`
    writes (plus `accessReview` when the request created an access review)."""
    rec: dict[str, Any] = {
        "seq": seq, "timestampUnixMs": 1765000000000 + seq, "user": {"username": user, "groups": sa_groups(user)}, "verb": verb,
        "resourceRequest": True, "apiGroup": group, "resource": resource, "subresource": "", "namespace": ns, "name": "", "path": "",
        "decision": decision, "statusCode": code, "responseStatus": {"code": code}, "durationUs": 900, "reason": "", "annotations": {},
    }
    if review is not None:
        rec["accessReview"] = copy.deepcopy(review)
    return rec


class FakeView:
    fc: "FakeCluster"
    user: str | None

    def request(self, method: str, path: str, body: Any = None) -> tuple[int, Any]:
        return self.fc.handle(method, path, body, self.user)

    def with_token(self, token: str) -> "FakeView":
        v = FakeView()
        v.fc, v.user = self.fc, self.fc.tokens.get(token, "invalid-token")
        return v

    def anonymous(self) -> "FakeView":
        v = FakeView()
        v.fc, v.user = self.fc, None
        return v


class FakeCluster(FakeView):
    """In-memory API server. The aggregated metrics path is modelled as two
    separate authorizers: the FRONT-PROXY (aggregator) authorizes the
    authenticated caller, forwards an identity (X-Remote-User/Group), and the
    BACKEND (metrics-server) runs delegated authorization (a
    SubjectAccessReview, logged in `backend_sars` and audited in `audit` in
    the exact `audit.rs` schema) for the FORWARDED identity.

    Bugs (each a deliberate server misbehaviour the gate must catch, unless
    noted): condition_stuck_false, slow_first_available, sticky_available,
    service_rewritten, local_fallback, pods_local_fallback,
    pods_stuck_after_scale, stale_route, native_no_resume, top_node_zero_cpu,
    zero_node_raw, raw_pods_empty_item, raw_pods_wrong_pod,
    raw_pods_zero_cpu, ns_pods_empty, top_breaks_after_scale, denied_allowed,
    reader_denied_nodes, anon_ok, frontend_skips_authz (alone: harmless, the
    backend still denies), privileged_forward, drop_forwarded_user,
    backend_skips_authz, backend_drops_namespace, rolebinding_cluster_wide,
    sar_always_allows, restore_always_conflicts, delete_ignored, steal_deploy,
    swap_deploy_at_scale, scale_conflict_once (benign), race:<path>,
    foreign_apiservice, preexisting_deploy, leftover_apiservice,
    stale_fixed_ns (benign), foreign_child_in_ns, untoken_at_delete:<path>,
    delete_conflict_once:<path> (benign), lost:<path> (benign: the write
    commits, its response is lost), late:<path> (the POST is lost and commits
    only after the first read-back), apiservice_conflict_once (benign: a
    concurrent label/annotation edit + 409 on the first restore),
    restore_new_uid, restore_spec_drift, restore_keeps_annotation,
    interrupt_in_top (SIGTERM during check 2), audit_no_review_subject (the
    audit log lacks `accessReview`), native_empty_body_before /
    native_empty_body_after (native /nodes answers HTTP 200 `{}` before the
    takeover / after the restore), native_pods_empty_body,
    foreign_v1alpha1_gadget_in_ns (served only in a non-preferred version),
    foreign_writer_during_teardown (a foreign configmap appears in the gate
    namespace mid-teardown), stale_local_on_takeover (benign for a correct
    gate: the taken-over APIService keeps the native `Available=True` /
    `Local` until its first probe, as the server did before it dropped the
    stale condition on the takeover write), stale_local_forever (the
    Service-backed APIService only ever reports `Available=True` / `Local`),
    stale_local_after_scale (after scaling back up it reports `Local`
    instead of a probed `Passed`)."""

    def __init__(self, clock: FakeClock, bugs: tuple[str, ...] = (), native: bool = False, version: dict[str, Any] | None = None, auth_cm: Any = "default") -> None:
        self.fc, self.user = self, "admin"
        self.clock = clock
        self.bugs = set(bugs)
        self.version = dict(version or RUSTKUBE_VERSION)
        self.auth_cm = good_auth_cm() if auth_cm == "default" else auth_cm
        self.objs: dict[str, dict[str, Any]] = {p: {"metadata": {"name": p.rsplit("/", 1)[1], "uid": "bootstrap", "resourceVersion": "1"}} for p in PREREQ}
        self.tokens: dict[str, str] = {}
        self.log: list[tuple[str, str, str | None, Any]] = []
        self.backend_sars: list[tuple[str | None, str, str, bool]] = []
        #: JSON-lines records in the shipped server's exact `audit.rs` schema.
        self.audit: list[dict[str, Any]] = []
        self.front_denied = False
        self.fired: set[str] = set()
        self.pending_late: dict[str, tuple[int, dict[str, Any]]] = {}
        self.pending_delete_202: dict[str, int] = {}
        self.interrupt: Callable[[], BaseException] | None = None
        self.seq = 0
        self.ready_since: float | None = None
        self.was_available = False
        self.ever_aggregated = False
        self.scaled_down_once = False
        self.restored = False
        if native:
            self.objs[APISVC] = {
                "apiVersion": "apiregistration.k8s.io/v1",
                "kind": "APIService",
                "metadata": {"name": "v1beta1.metrics.k8s.io", "uid": "native-uid", "resourceVersion": "1", "labels": dict(NATIVE_LABELS), "annotations": dict(NATIVE_ANNOTATIONS)},
                "spec": dict(NATIVE_SPEC),
            }
        if "foreign_apiservice" in self.bugs:
            self.objs[APISVC] = {
                "metadata": {"name": "v1beta1.metrics.k8s.io", "uid": "foreign-uid", "resourceVersion": "7", "labels": {"k8s-app": "metrics-server"}},
                "spec": {"group": "metrics.k8s.io", "version": "v1beta1", "service": {"namespace": "kube-system", "name": "metrics-server"}},
            }
        if "leftover_apiservice" in self.bugs:
            self.objs[APISVC] = {
                "metadata": {"name": "v1beta1.metrics.k8s.io", "uid": "old-uid", "resourceVersion": "8", "labels": {RUNKEY: "cd" * 12}, "annotations": {RUNKEY: "cd" * 12}},
                "spec": {"group": "metrics.k8s.io", "version": "v1beta1", "service": {"namespace": "kube-system", "name": "metrics-server"}},
            }
        if "preexisting_deploy" in self.bugs:
            self.objs[DEPLOY] = {"metadata": {"name": "metrics-server", "uid": "someone-else", "resourceVersion": "9"}, "spec": {"replicas": 1}}
        if "stale_fixed_ns" in self.bugs:
            self.objs["/api/v1/namespaces/rk-metrics-server-gate"] = {"metadata": {"name": "rk-metrics-server-gate", "uid": "older-run-ns", "resourceVersion": "3"}}

    # -- helpers -----------------------------------------------------------
    def once(self, key: str) -> bool:
        if key in self.bugs and key not in self.fired:
            self.fired.add(key)
            return True
        return False

    def bump(self, path: str) -> None:
        self.seq += 1
        self.objs[path]["metadata"]["resourceVersion"] = str(100 + self.seq)

    def writes(self) -> list[tuple[str, str]]:
        return [(m, p) for m, p, _, _ in self.log if m in ("POST", "PUT", "DELETE")]

    def replicas(self) -> int:
        d = self.objs.get(DEPLOY)
        return 0 if d is None else int((d.get("spec") or {}).get("replicas", 1))

    def backend_ready(self) -> bool:
        return self.replicas() >= 1 and self.ready_since is not None and self.clock.t - self.ready_since >= 10

    def apiservice(self) -> dict[str, Any] | None:
        return self.objs.get(APISVC)

    def aggregated(self) -> bool:
        a = self.apiservice()
        return a is not None and bool((a.get("spec") or {}).get("service"))

    def native_serving(self) -> bool:
        a = self.apiservice()
        return a is not None and not (a.get("spec") or {}).get("service") and not ("native_no_resume" in self.bugs and self.restored)

    def apiservice_view(self) -> dict[str, Any]:
        a = copy.deepcopy(self.objs[APISVC])
        if (a.get("spec") or {}).get("service"):
            avail = self.backend_ready()
            if "condition_stuck_false" in self.bugs:
                avail = False
            if "slow_first_available" in self.bugs and not self.scaled_down_once and self.clock.t < 70:
                avail = False
            if "sticky_available" in self.bugs and self.was_available:
                avail = True
            self.was_available = self.was_available or avail
            cond = {"type": "Available", "status": "True" if avail else "False", "reason": "Passed" if avail else "MissingEndpoints", "message": ""}
            stale = (
                ("stale_local_on_takeover" in self.bugs and not self.was_available)
                or "stale_local_forever" in self.bugs
                or ("stale_local_after_scale" in self.bugs and avail and self.scaled_down_once)
            )
            if stale:
                cond = {"type": "Available", "status": "True", "reason": "Local", "message": "Local APIServices are always available"}
            if "service_rewritten" in self.bugs:
                a["spec"]["service"] = {"namespace": "kube-system", "name": "local-metrics"}
        else:
            cond = {"type": "Available", "status": "True", "reason": "Local", "message": "Local APIServices are always available"}
        a["status"] = {"conditions": [cond]}
        return a

    # -- RBAC (shared by the front proxy, the backend's SAR, and /subjectaccessreviews)
    def rbac_allows(self, user: str | None, groups: list[str], resource: str, ns: str, serving: bool = True) -> bool:
        if user is None:
            return False
        if user == "admin" or "system:masters" in groups:
            return True
        if resource == "":
            return True  # discovery: system:discovery for every authenticated user
        if user == DENIED and "denied_allowed" in self.bugs:
            return True
        if user == READER and CRB_READER in self.objs:
            return not (resource == "nodes" and "reader_denied_nodes" in self.bugs)
        if user == SCOPED and RB_SCOPED in self.objs:
            if serving and "rolebinding_cluster_wide" in self.bugs:  # request path only; /subjectaccessreviews stays right
                return resource in ("pods", "nodes")
            return resource == "pods" and ns == "kube-system"
        return False

    @staticmethod
    def parse_metrics_path(path: str) -> tuple[str, str]:
        rest = path[len(MGV):].strip("/").split("/") if path != MGV else []
        if not rest:
            return "", ""
        if rest[0] == "namespaces" and len(rest) >= 3:
            return rest[2], rest[1]
        return rest[0], ""

    def metrics_doc(self, path: str, ns: str) -> dict[str, Any]:
        if path == MGV:
            return {"kind": "APIResourceList", "groupVersion": "metrics.k8s.io/v1beta1", "resources": [{"name": "nodes"}, {"name": "pods"}]}
        if path.endswith("/nodes"):
            cpu = "0" if "zero_node_raw" in self.bugs else "250000000n"
            return {"kind": "NodeMetricsList", "apiVersion": "metrics.k8s.io/v1beta1", "items": [{"metadata": {"name": NODE}, "window": "15s", "usage": {"cpu": cpu, "memory": "524288Ki"}}]}
        items: list[dict[str, Any]] = [{"metadata": {"name": "metrics-server-7f9c", "namespace": "kube-system"}, "containers": [{"name": "metrics-server", "usage": {"cpu": "5m", "memory": "20Mi"}}]}]
        if ns:
            scoped_items = [] if "ns_pods_empty" in self.bugs else [i for i in items if i["metadata"]["namespace"] == ns]
            if ns == "kube-system" and "scoped_leaks_foreign_pod" in self.bugs:
                scoped_items.append({"metadata": {"name": "leaked-pod", "namespace": "default"}, "containers": [{"name": "app", "usage": {"cpu": "2m", "memory": "8Mi"}}]})
            return {"kind": "PodMetricsList", "apiVersion": "metrics.k8s.io/v1beta1", "items": scoped_items}
        # raw_* bugs corrupt only the cluster-wide list (check 2's raw cross-check)
        if "raw_pods_wrong_pod" in self.bugs:
            items[0]["metadata"]["name"] = "metrics-server-other"
        if "raw_pods_zero_cpu" in self.bugs:
            items[0]["containers"][0]["usage"]["cpu"] = "0"
        if "raw_pods_empty_item" in self.bugs:
            items = [{}]
        return {"kind": "PodMetricsList", "apiVersion": "metrics.k8s.io/v1beta1", "items": items}

    def audit_record(self, user: str | None, verb: str, group: str, resource: str, ns: str, decision: str, code: int, review: dict[str, Any] | None = None) -> None:
        """Append one record exactly as `audit.rs` `AuditRecord::to_json_line`
        writes it (plus `accessReview` on an access-review create)."""
        rec: dict[str, Any] = {
            "seq": len(self.audit) + 1,
            "timestampUnixMs": 1765000000000 + len(self.audit),
            "user": {"username": user or "", "groups": self.groups_of(user) if user else []},
            "verb": verb,
            "resourceRequest": True,
            "apiGroup": group,
            "resource": resource,
            "subresource": "",
            "namespace": ns,
            "name": "",
            "path": "",
            "decision": decision,
            "statusCode": code,
            "responseStatus": {"code": code} if decision == "allow" else {"code": code, "message": "denied by RBAC"},
            "durationUs": 1200,
            "reason": "" if decision == "allow" else "denied by RBAC",
            # `audit.rs` always emits the admission/policy annotations map.
            "annotations": {} if group != "" else {"pod-security.kubernetes.io/enforce-policy": "privileged:latest"},
        }
        if review is not None:
            rec["accessReview"] = review
        self.audit.append(json.loads(json.dumps(rec)))

    def groups_of(self, user: str) -> list[str]:
        return sa_groups(user)

    def forbidden(self, user: str, resource: str, ns: str) -> tuple[int, Any]:
        where = f' in the namespace "{ns}"' if ns else ""
        return 403, status(403, "Forbidden", f'{resource}.metrics.k8s.io is forbidden: User "{user}" cannot list resource "{resource}" in API group "metrics.k8s.io"{where}')

    def metrics(self, path: str, user: str | None) -> tuple[int, Any]:
        self.front_denied = False
        st, doc = self._metrics(path, user)
        resource, ns = self.parse_metrics_path(path)
        if resource:
            decision = "not_evaluated" if user is None else ("deny" if self.front_denied else "allow")
            self.audit_record(user, "list", "metrics.k8s.io", resource, ns, decision, st)
        return st, doc

    def _metrics(self, path: str, user: str | None) -> tuple[int, Any]:
        if self.apiservice() is None:
            if "stale_route" in self.bugs and self.ever_aggregated:
                return 503, status(503, "ServiceUnavailable")
            return 404, status(404, "NotFound", "the server could not find the requested resource")
        resource, ns = self.parse_metrics_path(path)
        if user is None:
            if "anon_ok" not in self.bugs:
                return 401, status(401, "Unauthorized")
        elif "frontend_skips_authz" not in self.bugs and not self.rbac_allows(user, self.groups_of(user), resource, ns):
            self.front_denied = True
            return self.forbidden(user, resource, ns)  # front-proxy (aggregator) authorization
        if self.aggregated():
            fallback = ("local_fallback" in self.bugs and resource in ("nodes", "")) or ("pods_local_fallback" in self.bugs and resource == "pods")
            if not self.backend_ready() and not fallback:
                return 503, status(503, "ServiceUnavailable", "the server is currently unable to handle the request")
            if resource == "pods" and "pods_stuck_after_scale" in self.bugs and self.scaled_down_once:
                return 503, status(503, "ServiceUnavailable")
            if user is not None:
                fwd_user: str | None = user
                fwd_groups = self.groups_of(user)
                if "privileged_forward" in self.bugs:
                    fwd_user, fwd_groups = "system:kube-aggregator", ["system:masters"]
                if "drop_forwarded_user" in self.bugs:
                    fwd_user, fwd_groups = None, []
                if "drop_forwarded_groups" in self.bugs:
                    fwd_groups = []  # Astra R4: the proxy forwards the username but no groups
                backend_ns = "" if "backend_drops_namespace" in self.bugs else ns
                if "backend_skips_authz" in self.bugs:
                    allowed = True
                else:
                    allowed = self.rbac_allows(fwd_user, fwd_groups, resource, backend_ns)
                    self.backend_sars.append((fwd_user, resource, ns, allowed))
                    review = {
                        "user": fwd_user or "system:anonymous",
                        "groups": list(fwd_groups),
                        "resourceRequest": True,
                        "verb": "list",
                        "apiGroup": "metrics.k8s.io",
                        "resource": resource,
                        "subresource": "",
                        "namespace": backend_ns,
                        "name": "",
                        "path": "",
                        "allowed": allowed,
                    }
                    # metrics-server's own delegated SubjectAccessReview, audited by the server
                    self.audit_record(MS_SA, "create", "authorization.k8s.io", "subjectaccessreviews", "", "allow", 201, None if "audit_no_review_subject" in self.bugs else review)
                if not allowed:
                    return self.forbidden(fwd_user or "system:anonymous", resource, ns)  # backend delegated authz
            return 200, self.metrics_doc(path, ns)
        if not self.native_serving():
            return 503, status(503, "ServiceUnavailable")
        if "native_empty_body_before" in self.bugs and resource == "nodes" and not self.ever_aggregated:
            return 200, {}
        if "native_empty_body_after" in self.bugs and resource == "nodes" and self.restored:
            return 200, {}
        if "native_pods_empty_body" in self.bugs and resource == "pods":
            return 200, {}
        if resource == "pods":
            if "native_pods_down_before" in self.bugs and not self.ever_aggregated:
                return 503, status(503, "ServiceUnavailable")
            if "native_pods_no_resume" in self.bugs and self.restored:
                return 503, status(503, "ServiceUnavailable")
        return 200, self.metrics_doc(path, ns)

    # -- verbs --------------------------------------------------------------
    def handle(self, method: str, path: str, body: Any, user: str | None) -> tuple[int, Any]:
        self.log.append((method, path, user, copy.deepcopy(body)))
        if method == "GET":
            return self.get(path, user)
        if method == "POST":
            return self.post(path, body)
        if method == "PUT":
            return self.put(path, body)
        if method == "DELETE":
            return self.delete(path, body)
        return 405, status(405, "MethodNotAllowed")

    def discovery_doc(self, path: str) -> tuple[int, Any] | None:
        if path == "/api":
            if "discovery_api_500" in self.bugs:
                return 500, status(500, "InternalError")
            return 200, {"kind": "APIVersions", "versions": ["v1"]}
        if path == "/api/v1":
            return 200, {
                "kind": "APIResourceList",
                "groupVersion": "v1",
                "resources": [
                    {"name": "serviceaccounts", "namespaced": True, "verbs": ["get", "list", "create", "delete"]},
                    {"name": "configmaps", "namespaced": True, "verbs": ["get", "list", "create", "delete"]},
                    {"name": "secrets", "namespaced": True, "verbs": ["get", "list", "create", "delete"]},
                    {"name": "services", "namespaced": True, "verbs": ["get", "list", "create", "delete"]},
                    {"name": "pods", "namespaced": True, "verbs": ["get", "list", "create", "delete"]},
                    {"name": "pods/status", "namespaced": True, "verbs": ["get", "update"]},
                    {"name": "persistentvolumeclaims", "namespaced": True, "verbs": ["get", "list", "create", "delete"]},
                    {"name": "nodes", "namespaced": False, "verbs": ["get", "list"]},
                    {"name": "namespaces", "namespaced": False, "verbs": ["get", "list", "create", "delete"]},
                ],
            }
        if path == "/apis":
            if "discovery_apis_500" in self.bugs:
                return 500, status(500, "InternalError")
            groups = [
                {"name": "apps", "preferredVersion": {"groupVersion": "apps/v1"}, "versions": [{"groupVersion": "apps/v1"}]},
                {"name": "rbac.authorization.k8s.io", "preferredVersion": {"groupVersion": "rbac.authorization.k8s.io/v1"}, "versions": [{"groupVersion": "rbac.authorization.k8s.io/v1"}]},
                {"name": "batch", "preferredVersion": {"groupVersion": "batch/v1"}, "versions": [{"groupVersion": "batch/v1"}]},
                {"name": "example.com", "preferredVersion": {"groupVersion": "example.com/v1"}, "versions": [{"groupVersion": "example.com/v1"}, {"groupVersion": "example.com/v1alpha1"}]},
            ]
            return 200, {"kind": "APIGroupList", "groups": groups}
        if path == "/apis/apps/v1":
            return 200, {"kind": "APIResourceList", "groupVersion": "apps/v1", "resources": [{"name": "deployments", "namespaced": True, "verbs": ["get", "list"]}]}
        if path == "/apis/rbac.authorization.k8s.io/v1":
            return 200, {
                "kind": "APIResourceList",
                "groupVersion": "rbac.authorization.k8s.io/v1",
                "resources": [
                    {"name": "roles", "namespaced": True, "verbs": ["get", "list"]},
                    {"name": "rolebindings", "namespaced": True, "verbs": ["get", "list"]},
                    {"name": "clusterroles", "namespaced": False, "verbs": ["get", "list"]},
                ],
            }
        if path == "/apis/batch/v1":
            if "discovery_batch_500" in self.bugs:
                return 500, status(500, "InternalError")
            return 200, {"kind": "APIResourceList", "groupVersion": "batch/v1", "resources": [{"name": "jobs", "namespaced": True, "verbs": ["get", "list"]}]}
        if path == "/apis/example.com/v1":
            return 200, {"kind": "APIResourceList", "groupVersion": "example.com/v1", "resources": [{"name": "widgets", "namespaced": True, "verbs": ["get", "list"]}]}
        if path == "/apis/example.com/v1alpha1":
            # `widgets` is served in both versions (listed once); `gadgets` ONLY here.
            return 200, {
                "kind": "APIResourceList",
                "groupVersion": "example.com/v1alpha1",
                "resources": [{"name": "widgets", "namespaced": True, "verbs": ["get", "list"]}, {"name": "gadgets", "namespaced": True, "verbs": ["get", "list"]}],
            }
        return None

    def get(self, path: str, user: str | None) -> tuple[int, Any]:
        if path in self.pending_late:
            rem, obj = self.pending_late[path]
            if rem <= 1:
                self.pending_late.pop(path)
                self.objs[path] = obj
                if path == GATE_NS_PATH:
                    for coll, name in (("serviceaccounts", "default"), ("configmaps", "kube-root-ca.crt")):
                        self.objs[f"{path}/{coll}/{name}"] = {"metadata": {"name": name, "uid": f"ctrl-{name}", "resourceVersion": "2"}}
                    if "foreign_cr_in_ns" in self.bugs:
                        self.objs[f"/apis/example.com/v1/namespaces/{GNS}/widgets/w-1"] = {"metadata": {"name": "w-1", "uid": "foreign-cr", "resourceVersion": "5"}}
            else:
                self.pending_late[path] = (rem - 1, obj)
            return 404, status(404, "NotFound")
        if path in self.pending_delete_202:
            rem = self.pending_delete_202[path]
            if rem <= 1:
                self.pending_delete_202.pop(path)
                self.objs.pop(path, None)
            else:
                self.pending_delete_202[path] = rem - 1
        disc = self.discovery_doc(path)
        if disc is not None:
            return disc
        if path == "/version":
            return 200, dict(self.version)
        if path == "/api/v1/nodes":
            return 200, {"items": [{"metadata": {"name": NODE}, "status": {"conditions": [{"type": "Ready", "status": "True"}]}}]}
        if path == AUTH:
            return (200, copy.deepcopy(self.auth_cm)) if self.auth_cm is not None else (404, status(404, "NotFound"))
        if path == PODS_Q:
            pods = [{"metadata": {"name": "metrics-server-7f9c", "namespace": "kube-system"}}] if self.replicas() >= 1 else []
            return 200, {"items": pods}
        if path == APISVC:
            return (200, self.apiservice_view()) if APISVC in self.objs else (404, status(404, "NotFound"))
        if path.startswith(MGV):
            return self.metrics(path, user)
        if path in self.objs:
            return 200, copy.deepcopy(self.objs[path])
        base_path = path.split("?", 1)[0]
        if base_path.rsplit("/", 1)[-1] in LIST_PLURALS:
            if base_path.endswith("/jobs") and "list_jobs_500" in self.bugs:
                return 500, status(500, "InternalError")
            return 200, {"items": [copy.deepcopy(o) for k, o in self.objs.items() if k.rsplit("/", 1)[0] == base_path]}
        return 404, status(404, "NotFound")

    def new_obj(self, p: str, body: dict[str, Any]) -> dict[str, Any]:
        self.seq += 1
        obj = copy.deepcopy(body)
        obj["metadata"]["uid"] = f"uid-{self.seq}"
        obj["metadata"]["resourceVersion"] = str(100 + self.seq)
        return obj

    def post(self, path: str, body: Any) -> tuple[int, Any]:
        if path == SAR:
            spec = body["spec"]
            ra = spec["resourceAttributes"]
            allowed = "sar_always_allows" in self.bugs or self.rbac_allows(spec["user"], spec.get("groups") or [], ra["resource"], ra.get("namespace") or "", serving=False)
            return 201, {"kind": "SubjectAccessReview", "status": {"allowed": allowed}}
        if path.endswith("/token"):
            sa = path.split("/")[-2]
            tok = f"tok-{sa}-SECRETVALUE"
            self.tokens[tok] = f"system:serviceaccount:{GNS}:{sa}"
            if "steal_deploy" in self.bugs and DEPLOY in self.objs:
                self.objs[DEPLOY]["metadata"]["labels"][RUNKEY] = "ff" * 12
            if self.once("foreign_child_in_ns"):
                self.objs[f"{GATE_NS_PATH}/configmaps/someone-elses"] = {"metadata": {"name": "someone-elses", "uid": "foreign-cm", "resourceVersion": "5"}}
            if self.once("foreign_pvc_in_ns"):
                self.objs[f"{GATE_NS_PATH}/persistentvolumeclaims/data-0"] = {"metadata": {"name": "data-0", "uid": "foreign-pvc", "resourceVersion": "5"}}
            if self.once("foreign_job_in_ns"):
                self.objs[f"/apis/batch/v1/namespaces/{GNS}/jobs/batch-1"] = {"metadata": {"name": "batch-1", "uid": "foreign-job", "resourceVersion": "5"}}
            if self.once("foreign_v1alpha1_gadget_in_ns"):
                self.objs[f"/apis/example.com/v1alpha1/namespaces/{GNS}/gadgets/g-1"] = {"metadata": {"name": "g-1", "uid": "foreign-gadget", "resourceVersion": "5"}}
            if self.once("foreign_cr_in_ns"):
                self.objs[f"/apis/example.com/v1/namespaces/{GNS}/widgets/w-1"] = {"metadata": {"name": "w-1", "uid": "foreign-cr", "resourceVersion": "5"}}
            return 201, {"kind": "TokenRequest", "status": {"token": tok, "expirationTimestamp": "2027-01-15T00:10:00Z"}}
        p = f"{path}/{body['metadata']['name']}"
        if f"create_500_secret:{p}" in self.bugs:
            return 500, {"kind": "Status", "status": "Failure", "code": 500, "reason": "InternalError", "message": "leaked TOPSECRET-CREATE-BODY"}
        if f"race:{p}" in self.bugs and p not in self.objs:
            self.objs[p] = {"metadata": {"name": body["metadata"]["name"], "uid": "racer-uid", "resourceVersion": "4"}}
        if p in self.objs:
            return 409, status(409, "AlreadyExists")
        obj = self.new_obj(p, body)
        if self.once(f"lost_never_commits:{p}"):
            return 0, "transport error: connection reset by peer"
        if self.once(f"late:{p}"):
            self.pending_late[p] = (1, obj)
            return 0, "transport error: connection reset by peer"
        if self.once(f"late3:{p}"):
            self.pending_late[p] = (3, obj)
            return 0, "transport error: connection reset by peer"
        self.objs[p] = obj
        if p == GATE_NS_PATH:
            for coll, name in (("serviceaccounts", "default"), ("configmaps", "kube-root-ca.crt")):
                self.objs[f"{p}/{coll}/{name}"] = {"metadata": {"name": name, "uid": f"ctrl-{name}", "resourceVersion": "2"}}
        if p == DEPLOY:
            self.ready_since = self.clock.t
        if p == APISVC:
            self.ever_aggregated = True
        if self.once(f"lost:{p}"):
            return 0, "transport error: connection reset by peer"
        return 201, copy.deepcopy(obj)

    def put_scale(self, body: Any) -> tuple[int, Any]:
        if self.once("swap_deploy_at_scale") and DEPLOY in self.objs:
            self.objs[DEPLOY] = {"metadata": {"name": "metrics-server", "namespace": "kube-system", "uid": "replacement-uid", "resourceVersion": "900", "labels": {"k8s-app": "metrics-server"}}, "spec": {"replicas": 1}}
        if self.once("scale_conflict_once") and DEPLOY in self.objs:
            self.bump(DEPLOY)
        cur = self.objs.get(DEPLOY)
        if cur is None:
            return 404, status(404, "NotFound")
        meta = body.get("metadata") or {}
        if meta.get("uid") and meta["uid"] != cur["metadata"].get("uid"):
            return 409, status(409, "Conflict", "Precondition failed: UID")
        if meta.get("resourceVersion") and meta["resourceVersion"] != cur["metadata"].get("resourceVersion"):
            return 409, status(409, "Conflict", "the object has been modified")
        r = int(body["spec"]["replicas"])
        cur.setdefault("spec", {})["replicas"] = r
        self.bump(DEPLOY)
        if cur["metadata"].get("uid") == "replacement-uid":
            return 200, {"kind": "Scale", "spec": {"replicas": r}}
        if r >= 1:
            self.ready_since = self.clock.t
        else:
            self.scaled_down_once = True
        return 200, {"kind": "Scale", "spec": {"replicas": r}}

    def put(self, path: str, body: Any) -> tuple[int, Any]:
        if path == SCALE:
            return self.put_scale(body)
        cur = self.objs.get(path)
        if cur is None:
            return 404, status(404, "NotFound")
        restoring = path == APISVC and not (body.get("spec") or {}).get("service")
        if path == APISVC and not restoring and "takeover_returns_native_doc_400" in self.bugs:
            return 400, copy.deepcopy(cur)
        if restoring and "restore_always_conflicts" in self.bugs:
            return 409, status(409, "Conflict")
        if restoring and self.once("apiservice_conflict_once"):
            cur["metadata"].setdefault("labels", {})["team"] = "observability"
            cur["metadata"].setdefault("annotations", {})["example.com/concurrent"] = "edit"
            self.bump(path)
        rv = (body.get("metadata") or {}).get("resourceVersion")
        if rv and rv != cur["metadata"].get("resourceVersion"):
            return 409, status(409, "Conflict")
        new = copy.deepcopy(body)
        new["metadata"]["uid"] = cur["metadata"]["uid"]
        self.seq += 1
        new["metadata"]["resourceVersion"] = str(100 + self.seq)
        new.pop("status", None)
        if restoring:
            if "restore_new_uid" in self.bugs:
                new["metadata"]["uid"] = "recreated-uid"
            if "restore_spec_drift" in self.bugs:
                new["spec"]["versionPriority"] = 15
            if "restore_keeps_annotation" in self.bugs:
                new["metadata"].setdefault("annotations", {})[RUNKEY] = RUN
        self.objs[path] = new
        if path == APISVC:
            if (new.get("spec") or {}).get("service"):
                self.ever_aggregated = True
            elif self.ever_aggregated:
                self.restored = True
        if self.once(f"lost:{path}"):
            return 0, "transport error: connection reset by peer"
        return 200, copy.deepcopy(new)

    def delete(self, path: str, body: Any) -> tuple[int, Any]:
        if path == APISVC and self.once("foreign_writer_during_teardown"):
            # A foreign writer creates an object in the gate namespace while
            # teardown runs (after any listing could have happened).
            self.objs[f"{GATE_NS_PATH}/configmaps/late-foreign"] = {"metadata": {"name": "late-foreign", "uid": "late-foreign-uid", "resourceVersion": "9"}}
        cur = self.objs.get(path)
        if cur is None:
            return 404, status(404, "NotFound")
        if self.once(f"untoken_at_delete:{path}"):
            (cur["metadata"].get("labels") or {}).pop(RUNKEY, None)
            self.bump(path)
        if self.once(f"delete_conflict_once:{path}"):
            self.bump(path)
        pre = (body or {}).get("preconditions") or {}
        if pre.get("uid") and pre["uid"] != cur["metadata"].get("uid"):
            return 409, status(409, "Conflict", "Precondition failed: UID")
        if pre.get("resourceVersion") and pre["resourceVersion"] != cur["metadata"].get("resourceVersion"):
            return 409, status(409, "Conflict", "Precondition failed: ResourceVersion")
        if "delete_ignored" in self.bugs and path == DEPLOY:
            return 200, {"kind": "Status", "status": "Success"}
        if "apiservice_delete_202_stuck" in self.bugs and path == APISVC:
            return 202, {"kind": "Status", "status": "Success"}
        if self.once("apiservice_delete_202_then_gone") and path == APISVC:
            self.pending_delete_202[path] = 2
            return 202, {"kind": "Status", "status": "Success"}
        del self.objs[path]
        if path == GATE_NS_PATH:
            for k in [k for k in self.objs if k.startswith(GATE_NS_PATH + "/")]:
                del self.objs[k]
        return 200, {"kind": "Status", "status": "Success"}

    def top(self, args: list[str]) -> dict[str, Any]:
        if self.interrupt is not None and self.once("interrupt_in_top"):
            raise self.interrupt()
        if self.aggregated():
            ok = self.backend_ready()
        else:
            ok = self.apiservice() is not None and self.native_serving()
        if "top_breaks_after_scale" in self.bugs and self.scaled_down_once:
            ok = False
        res = {"args": ["--kubeconfig", "/secret/kubeconfig/path", "top", *args], "rc": 0 if ok else 1, "stdout": "", "stderr": "", "timed_out": False}
        if not ok:
            res["stderr"] = (
                "error: Metrics API not available\n"
                "I1206 loader.go:395] Config loaded from file: /secret/kubeconfig/path\n"
                "I1206 round_trippers.go:466] curl -H 'Authorization: Bearer tok-metrics-reader-SECRETVALUE' --kubeconfig=/secret/kubeconfig/path\n"
            )
        elif args[0] == "nodes":
            cpu = "0m" if "top_node_zero_cpu" in self.bugs else "250m"
            res["stdout"] = f"{NODE}   {cpu}   12%   512Mi   30%\n"
        else:
            res["stdout"] = "kube-system   metrics-server-7f9c   5m   20Mi\nkube-system   coredns-55cb   0m   15Mi\n"
        return res


class FakeForwardingObserver:
    """The shipped server's audit log as the harness sees it: the fake
    cluster's records in the exact `audit.rs` schema, read after a cursor."""

    source = "audit-log"

    def __init__(self, fc: FakeCluster, mod: Any) -> None:
        self.fc = fc
        self.mod = mod

    def snapshot(self) -> int:
        return len(self.fc.audit)

    def records_since(self, cursor: int) -> list[Any]:
        return copy.deepcopy(self.fc.audit[cursor:])


def run_scenario(
    mod: Any = h,
    bugs: tuple[str, ...] = (),
    native: bool = False,
    version: dict[str, Any] | None = None,
    auth_cm: Any = "default",
    image: str = PIN_IMAGE,
    observe_forwarding: bool = True,
    exclusive: bool = True,
    **opt: Any,
) -> tuple[FakeCluster, dict[str, Any], dict[str, Any]]:
    clock = FakeClock()
    fc = FakeCluster(clock, bugs, native, version, auth_cm)
    opts = mod.GateOptions(
        image=image, run_id=RUN, clock=clock, poll_interval=1.0, available_timeout=60.0, metrics_timeout=60.0, authz_timeout=30.0, teardown_timeout=30.0, **opt
    )
    ev: dict[str, Any] = {}
    meta: dict[str, Any] = {"mode": "kubeconfig", "allow_control": opts.allow_control}
    fc.interrupt = lambda: mod.Interrupted(signal.SIGTERM)
    observer = FakeForwardingObserver(fc, mod) if observe_forwarding else None
    with contextlib.redirect_stderr(io.StringIO()):
        try:
            mod.run_gate(mod.Ctx(api=fc, top=fc.top, opts=opts, forwarding_observer=observer, exclusive_cluster=exclusive), ev)
        except mod.GateError as exc:
            ev["error"] = str(exc)
        except mod.Interrupted as exc:
            ev["error"] = f"cancelled by {exc.name}"
            meta["interrupted"] = exc.name
    report = mod.finalize_report(ev, meta, opts.require_native_yield)
    return fc, ev, report


def baseline_paths(fc: FakeCluster) -> set[str]:
    return set(fc.objs)


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------


class TestPinsAndManifests(unittest.TestCase):
    def test_versions_pin_is_digest_pinned_upstream(self) -> None:
        pin = h.metrics_server_pin(h.load_json(h.VERSIONS_FILE))
        self.assertEqual(pin["version"], "v0.9.1")
        self.assertEqual(pin["image"], PIN_IMAGE)
        self.assertEqual(pin["digest"], "sha256:9b0ba1926e1d3089673f45461c3c1416109dea33b3ba3434048defd380df329b")

    def test_validate_image_rejects_lookalikes(self) -> None:
        h.validate_image(PIN_IMAGE, "v0.9.1")
        dig = PIN_IMAGE.split("@", 1)[1]
        for bad in (
            "registry.k8s.io/metrics-server/metrics-server:v0.9.1",
            "registry.k8s.io/metrics-server/metrics-server-evil:v0.9.1@" + dig,
            "docker.io/metrics-server/metrics-server:v0.9.1@" + dig,
            "registry.k8s.io/metrics-server/metrics-server/sub:v0.9.1@" + dig,
            "registry.k8s.io/metrics-server/metrics-server:v0.9.1@sha256:abc",
            "registry.k8s.io/metrics-server/metrics-server:latest@" + dig,
        ):
            with self.assertRaises(h.GateError, msg=bad):
                h.validate_image(bad)
        with self.assertRaises(h.GateError):
            h.validate_image(PIN_IMAGE, "v0.9.0")

    def test_rendered_objects_match_pinned_components_yaml_render(self) -> None:
        versions = h.load_json(h.VERSIONS_FILE)
        want = versions["metrics_server"]["components_yaml"]["rendered_objects_sha256"]
        self.assertEqual(h.rendered_objects_sha256("registry.k8s.io/metrics-server/metrics-server:v0.9.1"), want)
        drifted = copy.deepcopy(versions)
        drifted["metrics_server"]["components_yaml"]["rendered_objects_sha256"] = "0" * 64
        with self.assertRaises(h.GateError):
            h.metrics_server_pin(drifted)

    def test_kubectl_pin_comes_from_skew_pins(self) -> None:
        pin = h.kubectl_pin(h.load_json(h.VERSIONS_FILE), h.load_json(h.SKEW_VERSIONS), "linux/amd64")
        self.assertEqual(pin.version, "v1.37.3")
        self.assertTrue(pin.url.startswith("https://dl.k8s.io/"))
        with self.assertRaises(h.GateError):
            h.kubectl_pin({"kubectl": {"slot": "1.37", "version": "v1.37.9"}}, h.load_json(h.SKEW_VERSIONS), "linux/amd64")

    def test_stage_kubectl_verifies_hash(self) -> None:
        payload = b"#!/bin/sh\necho kubectl\n"
        good = h.ToolPin("kubectl", "v1.37.3", "https://example.invalid/kubectl", hashlib.sha256(payload).hexdigest())
        with tempfile.TemporaryDirectory() as td:
            base = pathlib.Path(td)
            stage = h.ensure_private_dir(base / "stage")
            quiet = contextlib.redirect_stderr(io.StringIO())
            quiet.__enter__()
            self.addCleanup(quiet.__exit__, None, None, None)
            out = h.stage_kubectl(base / "cache", stage, good, lambda url, dest: dest.write_bytes(payload))
            self.assertEqual(out.read_bytes(), payload)
            self.assertEqual(stat.S_IMODE(out.stat().st_mode), 0o700)
            bad = h.ToolPin("kubectl", "v1.37.4", good.url, "f" * 64)
            with self.assertRaises(h.GateError):
                h.stage_kubectl(base / "cache", stage, bad, lambda url, dest: dest.write_bytes(payload))

    def test_plan_stamps_every_object_and_creates_apiservice_last(self) -> None:
        plan = h.build_plan(PIN_IMAGE, RUN)
        self.assertEqual(plan[0].path, GATE_NS_PATH)
        self.assertEqual(plan[-1].path, APISVC)
        self.assertEqual(len(plan), 6 + 9)
        self.assertEqual([p.path for p in plan[4:6]], [CRB_READER, RB_SCOPED])
        rb = plan[5].obj
        self.assertEqual((rb["kind"], rb["metadata"]["namespace"], rb["roleRef"]["name"]), ("RoleBinding", "kube-system", "system:aggregated-metrics-reader"))
        self.assertEqual(rb["subjects"], [{"kind": "ServiceAccount", "name": "metrics-scoped", "namespace": GNS}])
        self.assertNotEqual(h.build_plan(PIN_IMAGE, "cd" * 12)[0].path, GATE_NS_PATH, "the gate namespace is per run")
        for p in plan:
            self.assertEqual(p.obj["metadata"]["labels"]["rk-metrics-server-run-id"], RUN)
            self.assertEqual(p.obj["metadata"]["annotations"]["rk-metrics-server-run-id"], RUN)
        dep = next(p for p in plan if p.path == DEPLOY).obj
        self.assertEqual(dep["spec"]["template"]["spec"]["containers"][0]["image"], PIN_IMAGE)
        self.assertNotIn("--kubelet-insecure-tls", dep["spec"]["template"]["spec"]["containers"][0]["args"])
        self.assertIn("--kubelet-insecure-tls", next(p for p in h.build_plan(PIN_IMAGE, RUN, True) if p.path == DEPLOY).obj["spec"]["template"]["spec"]["containers"][0]["args"])
        self.assertTrue(h.points_to_stock_service(plan[-1].obj))
        with self.assertRaises(h.GateError):
            h.build_plan(PIN_IMAGE, "not-hex")


class TestIdentityAndParsing(unittest.TestCase):
    def test_identity(self) -> None:
        self.assertEqual(h.verify_server_identity(RUSTKUBE_VERSION, False)["counts_for_gate"], True)
        with self.assertRaises(h.GateError):
            h.verify_server_identity(K3S_VERSION, False)
        with self.assertRaises(h.GateError):
            h.verify_server_identity(dict(RUSTKUBE_VERSION, compiler="gc"), False)
        with self.assertRaises(h.GateError):
            h.verify_server_identity(dict(RUSTKUBE_VERSION, gitCommit="deadbeef"), False)
        with self.assertRaises(h.GateError):
            h.verify_server_identity(dict(RUSTKUBE_VERSION, minor="36"), False)
        info = h.verify_server_identity(K3S_VERSION, True)
        self.assertEqual((info["identity"], info["counts_for_gate"]), ("control", False))
        self.assertFalse(h.verify_server_identity(RUSTKUBE_VERSION, True)["counts_for_gate"])

    def test_quantities(self) -> None:
        F = h.fractions.Fraction
        self.assertEqual(h.parse_quantity("250m"), F(1, 4))
        self.assertEqual(h.parse_quantity("250000000n"), F(1, 4))
        self.assertEqual(h.parse_quantity("512Mi"), 512 * 2**20)
        self.assertEqual(h.parse_quantity("1.5Gi"), 3 * 2**29)
        self.assertEqual(h.parse_quantity("2"), 2)
        for bad in ("", "abc", "-1", "1Zi", "<unknown>", None):
            with self.assertRaises(h.GateError):
                h.parse_quantity(bad)

    def test_top_tables(self) -> None:
        nodes = h.parse_top_nodes("node-a   250m   12%   512Mi   30%\nnode-b   <unknown>   <unknown>   <unknown>   <unknown>\n")
        self.assertEqual(nodes["node-a"]["cpu_cores"], h.fractions.Fraction(1, 4))
        self.assertIsNone(nodes["node-b"]["cpu_cores"])
        pods = h.parse_top_pods("kube-system   metrics-server-1   3m   18Mi\n")
        self.assertEqual(pods[0]["memory_bytes"], 18 * 2**20)
        with self.assertRaises(h.GateError):
            h.parse_top_nodes("node-a 1m\n")
        with self.assertRaises(h.GateError):
            h.parse_top_pods("kube-system x 1m\n")

    def test_apiservice_classification(self) -> None:
        self.assertEqual(h.classify_existing_apiservice(404, None), "absent")
        native = {"metadata": {"labels": {"kube-aggregator.kubernetes.io/automanaged": "onstart"}}, "spec": {"group": "metrics.k8s.io"}}
        self.assertEqual(h.classify_existing_apiservice(200, native), "native")
        remote = copy.deepcopy(native)
        remote["spec"]["service"] = {"namespace": "kube-system", "name": "metrics-server"}
        self.assertEqual(h.classify_existing_apiservice(200, remote), "foreign")
        self.assertEqual(h.classify_existing_apiservice(200, {"metadata": {}, "spec": {}}), "foreign")
        with self.assertRaises(h.GateError):
            h.classify_existing_apiservice(500, None)

    def test_owned_by_requires_uid_label_and_annotation(self) -> None:
        doc = {"metadata": {"uid": "u1", "labels": {"rk-metrics-server-run-id": RUN}, "annotations": {"rk-metrics-server-run-id": RUN}}}
        self.assertTrue(h.owned_by(doc, "u1", RUN))
        self.assertFalse(h.owned_by(doc, "u2", RUN))
        self.assertFalse(h.owned_by(doc, None, RUN))
        self.assertFalse(h.owned_by(doc, "u1", "cd" * 12))
        no_ann = copy.deepcopy(doc)
        no_ann["metadata"]["annotations"] = {}
        self.assertFalse(h.owned_by(no_ann, "u1", RUN))


class TestPemAndAuthConfigMap(unittest.TestCase):
    def test_ca_bundle_ok(self) -> None:
        certs = h.parse_pem_bundle(pem(make_cert()) + pem(make_cert()), WALL0)
        self.assertEqual(len(certs), 2)
        self.assertTrue(all(c["is_ca"] for c in certs))

    def test_bundle_rejections(self) -> None:
        for bad in (
            pem(make_cert(ca=False)),
            pem(make_cert(with_ext=False)),
            pem(make_cert(not_after="210101000000Z")),
            pem(make_cert(not_before="400101000000Z")),
            "-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n",
            pem(make_cert()[:-5]),
            pem(make_cert() + b"\x00"),
            "-----BEGIN CERTIFICATE-----\nAAAA\n",
            "",
            None,
        ):
            with self.assertRaises(h.GateError):
                h.parse_pem_bundle(bad, WALL0)

    def test_parses_system_trust_store_when_present(self) -> None:
        bundle = pathlib.Path("/etc/ssl/certs/ca-certificates.crt")
        if not bundle.is_file():
            self.skipTest("no system CA bundle")
        text = bundle.read_text(encoding="ascii", errors="replace")
        blocks = h.PEM_RE.findall(text)
        self.assertGreater(len(blocks), 10)
        parsed = [h.parse_certificate(base64.b64decode("".join(b.split()))) for b in blocks]
        self.assertGreater(sum(1 for p in parsed if p["is_ca"]), len(parsed) // 2)

    def test_auth_configmap(self) -> None:
        out = h.validate_auth_configmap(200, good_auth_cm(), WALL0)
        self.assertEqual(out["ca_bundles"], {"client-ca-file": 1, "requestheader-client-ca-file": 2})
        self.assertEqual(out["lists"]["requestheader-username-headers"], ["X-Remote-User"])
        with self.assertRaises(h.GateError):
            h.validate_auth_configmap(404, None, WALL0)
        mutations: list[Callable[[dict[str, Any]], None]] = [
            lambda d: d.pop("client-ca-file"),
            lambda d: d.pop("requestheader-client-ca-file"),
            lambda d: d.update({"requestheader-client-ca-file": "not pem"}),
            lambda d: d.update({"client-ca-file": pem(make_cert(ca=False))}),
            lambda d: d.pop("requestheader-allowed-names"),
            lambda d: d.update({"requestheader-username-headers": "X-Remote-User"}),
            lambda d: d.update({"requestheader-username-headers": "[]"}),
            lambda d: d.update({"requestheader-group-headers": "[]"}),
            lambda d: d.update({"requestheader-extra-headers-prefix": '[""]'}),
            lambda d: d.update({"requestheader-allowed-names": "{}"}),
        ]
        for i, mut in enumerate(mutations):
            cm = good_auth_cm()
            mut(cm["data"])
            with self.assertRaises(h.GateError, msg=f"mutation {i}"):
                h.validate_auth_configmap(200, cm, WALL0)
        cm = good_auth_cm()
        cm["data"]["requestheader-allowed-names"] = "[]"  # upstream: any CN signed by the CA
        h.validate_auth_configmap(200, cm, WALL0)


class TestGateEndToEnd(unittest.TestCase):
    def test_pass_without_native(self) -> None:
        fc, ev, rep = run_scenario()
        self.assertEqual(rep["verdict"], "PASS", rep["failures"])
        # P1-1: a PASS without a proven native yield/resume NEVER counts.
        self.assertFalse(rep["counts_for_gate"])
        self.assertTrue(any("native endpoint yields and resumes cleanly: not-exercised" in r for r in rep["gate_ineligible_reasons"]))
        self.assertEqual(
            rep["exit_criteria"],
            {
                "APIService Available=True": "proven",
                "kubectl top nodes/pods served via the aggregated path": "proven",
                "front-proxy identity forwarding": "proven",
                "native endpoint yields and resumes cleanly": "not-exercised",
            },
        )
        self.assertEqual(set(fc.objs), set(PREREQ), "teardown must leave exactly the pre-run objects")
        self.assertEqual(ev["checks"]["scale"]["down_nodes_http"], 503)
        self.assertEqual(ev["checks"]["authz"]["anonymous_http"], 401)
        self.assertEqual(ev["teardown"]["route_removed"], {"apiservice_http": 404, "group_http": 404})

    def test_pass_with_native_yield_and_resume(self) -> None:
        fc, ev, rep = run_scenario(native=True, require_native_yield=True)
        self.assertEqual(rep["verdict"], "PASS", rep["failures"])
        self.assertTrue(rep["counts_for_gate"], rep["gate_ineligible_reasons"])
        self.assertEqual(rep["gate_ineligible_reasons"], [])
        self.assertEqual(rep["exit_criteria"]["native endpoint yields and resumes cleanly"], "proven")
        a = fc.objs[APISVC]
        self.assertEqual(a["metadata"]["uid"], "native-uid")
        self.assertEqual(a["spec"], NATIVE_SPEC)
        self.assertEqual(a["metadata"]["labels"], NATIVE_LABELS)
        self.assertEqual(a["metadata"]["annotations"], NATIVE_ANNOTATIONS)
        nr = ev["teardown"]["native_resumed"]
        for k in ("original_uid", "spec_exact", "run_label_removed", "run_annotation_removed", "labels_restored", "ok"):
            self.assertIs(nr[k], True, k)
        self.assertEqual(set(fc.objs), set(PREREQ) | {APISVC})
        self.assertNotIn(("DELETE", APISVC), fc.writes())

    def test_refusals_write_nothing(self) -> None:
        cases = {
            "non-rustkube": dict(version=K3S_VERSION),
            "foreign-apiservice": dict(bugs=("foreign_apiservice",)),
            "leftover-from-other-run": dict(bugs=("leftover_apiservice",)),
            "preexisting-deployment": dict(bugs=("preexisting_deploy",)),
            "missing-auth-cm": dict(auth_cm=None),
            "require-native-without-native": dict(require_native_yield=True),
            "no-metrics-api-but-native": dict(native=True, no_metrics_api=True),
        }
        for name, kw in cases.items():
            with self.subTest(name):
                fc, ev, rep = run_scenario(**kw)
                self.assertEqual(rep["verdict"], "FAIL")
                self.assertEqual(fc.writes(), [], f"{name}: refusal must not write anything")
                self.assertIn("error", ev)

    def test_allow_control_runs_but_never_counts(self) -> None:
        fc, ev, rep = run_scenario(version=K3S_VERSION, allow_control=True)
        self.assertEqual(rep["verdict"], "PASS", rep["failures"])
        self.assertFalse(rep["counts_for_gate"])
        self.assertEqual(rep["server"]["gitCommit"], "0123abcd")

    def test_bug_matrix_fails_and_still_tears_down(self) -> None:
        expect = {
            "condition_stuck_false": "never became Available=True",
            "slow_first_available": "never became Available=True",
            "service_rewritten": "spec.service does not point",
            "top_node_zero_cpu": "is not positive",
            "zero_node_raw": "NodeMetrics missing or non-positive",
            "denied_allowed": "want 403",
            "reader_denied_nodes": "authorized SA",
            "anon_ok": "anonymous request",
            "sticky_available": "did not transition to Available=False",
            "local_fallback": "no local fallback",
            "top_breaks_after_scale": "did not recover",
            "stale_route": "aggregated route not removed",
        }
        for bug, needle in expect.items():
            with self.subTest(bug):
                fc, ev, rep = run_scenario(bugs=(bug,))
                self.assertEqual(rep["verdict"], "FAIL")
                self.assertTrue(any(needle in f for f in rep["failures"]), (bug, rep["failures"]))
                self.assertEqual(set(fc.objs), set(PREREQ), f"{bug}: teardown must still remove everything")

    def test_service_backed_available_rejects_stale_local(self) -> None:
        sba = h.service_backed_available
        self.assertTrue(sba({"status": "True", "reason": "Passed"}))
        self.assertFalse(sba({"status": "True", "reason": "Local"}))
        self.assertFalse(sba({"status": "False", "reason": "FailedDiscoveryCheck"}))
        self.assertFalse(sba(None))
        ok = {"owned": True, "points_to_stock_service": True, "condition": {"status": "True", "reason": "Passed"}}
        self.assertEqual(h.judge_available(ok), [])
        stale = dict(ok, condition={"status": "True", "reason": "Local"})
        self.assertTrue(any("stale `Local`" in f for f in h.judge_available(stale)))
        self.assertIsNone(h._cond_is(stale, "True"))
        self.assertIs(h._cond_is(ok, "True"), ok)
        down = dict(ok, condition={"status": "False", "reason": "MissingEndpoints"})
        self.assertIs(h._cond_is(down, "False"), down)

    def test_stale_local_after_takeover_waits_for_the_probe(self) -> None:
        """The verifier's false `proven` in 0.003s: a taken-over APIService
        still reporting the native `Available=True` / `Local` is NOT
        Available; the gate waits for the real probe (`Passed`)."""
        self.assertTrue(p_stale_local_takeover_waits(h))
        for native in (False, True):
            with self.subTest(native=native):
                fc, ev, rep = run_scenario(bugs=("stale_local_on_takeover",), native=native, require_native_yield=native)
                self.assertEqual(rep["verdict"], "PASS", rep["failures"])
                av = ev["checks"]["available"]
                self.assertEqual(av["condition"]["reason"], "Passed")
                self.assertGreaterEqual(av["elapsed_s"], 10.0)
                if native:
                    # Restoring the native APIService still accepts `Local`.
                    nr = ev["teardown"]["native_resumed"]
                    self.assertIs(nr["ok"], True)
                    self.assertEqual(nr["condition"]["reason"], "Local")

    def test_stale_local_forever_and_after_scale_fail(self) -> None:
        self.assertTrue(p_stale_local_never_available(h))
        self.assertTrue(p_bug("stale_local_after_scale")(h))
        _, _, rep = run_scenario(bugs=("stale_local_after_scale",))
        self.assertTrue(any("did not return to Available=True" in f for f in rep["failures"]), rep["failures"])

    def test_native_that_does_not_resume_fails(self) -> None:
        fc, ev, rep = run_scenario(bugs=("native_no_resume",), native=True)
        self.assertEqual(rep["verdict"], "FAIL")
        self.assertEqual(rep["exit_criteria"]["native endpoint yields and resumes cleanly"], "failed")
        self.assertTrue(any("did not resume" in f for f in rep["failures"]))

    def test_leftovers_fail(self) -> None:
        fc, ev, rep = run_scenario(bugs=("delete_ignored",))
        self.assertEqual(rep["verdict"], "FAIL")
        self.assertIn(DEPLOY, ev["teardown"]["leftovers"])

    def test_creation_race_stops_and_deletes_only_ours(self) -> None:
        fc, ev, rep = run_scenario(bugs=(f"race:{SERVICE}",))
        self.assertEqual(rep["verdict"], "FAIL")
        self.assertIn("409", ev["error"])
        self.assertEqual(fc.objs[SERVICE]["metadata"]["uid"], "racer-uid")
        self.assertNotIn(("DELETE", SERVICE), fc.writes())
        self.assertNotIn(("POST", "/apis/apiregistration.k8s.io/v1/apiservices"), fc.writes())
        self.assertEqual(set(fc.objs), set(PREREQ) | {SERVICE})
        self.assertEqual(rep["exit_criteria"]["APIService Available=True"], "not-run")

    def test_stolen_deployment_is_never_scaled_or_deleted(self) -> None:
        fc, ev, rep = run_scenario(bugs=("steal_deploy",))
        self.assertEqual(rep["verdict"], "FAIL")
        self.assertNotIn(("PUT", SCALE), fc.writes())
        self.assertNotIn(("DELETE", DEPLOY), fc.writes())
        self.assertIn(DEPLOY, fc.objs)
        self.assertTrue(any("NOT touched" in f for f in rep["failures"]))

    def test_teardown_deletes_only_owned_paths_with_uid_preconditions(self) -> None:
        fc, ev, _ = run_scenario()
        owned = {r["path"]: r["uid"] for r in ev["owned"]}
        deletes = [(p, b) for m, p, _, b in fc.log if m == "DELETE"]
        self.assertEqual({p for p, _ in deletes}, set(owned))
        for p, body in deletes:
            self.assertEqual(body["preconditions"]["uid"], owned[p])
        self.assertEqual([p for p, _ in deletes][0], APISVC, "the aggregated route goes first")
        self.assertEqual([p for p, _ in deletes][-1], GATE_NS_PATH)

    def test_report_redacts_tokens_and_paths(self) -> None:
        _, _, rep = run_scenario()
        text = json.dumps(rep)
        self.assertNotIn("SECRETVALUE", text)
        self.assertNotIn("/secret/kubeconfig/path", text)

    def test_evaluate_never_passes_partial_evidence(self) -> None:
        _, ev, _ = run_scenario()
        self.assertEqual(h.evaluate(ev), [])
        for name in h.CHECKS:
            partial = copy.deepcopy(ev)
            del partial["checks"][name]
            self.assertTrue(any(f"check {name} did not run" in f for f in h.evaluate(partial)))
        self.assertTrue(h.evaluate({}))
        no_td = copy.deepcopy(ev)
        del no_td["teardown"]
        self.assertIn("teardown did not run", h.evaluate(no_td))


def native_pass_ev() -> dict[str, Any]:
    return run_scenario(native=True, require_native_yield=True)[1]


class TestR2GateEvidence(unittest.TestCase):
    """Astra R1 P1-1 .. P1-4."""

    def test_p1_1_counts_requires_native_proven(self) -> None:
        ev = native_pass_ev()
        self.assertTrue(h.finalize_report(ev, {"allow_control": False})["counts_for_gate"])
        for nc_ev in (run_scenario()[1], run_scenario(native=True, bugs=("native_no_resume",))[1]):
            rep = h.finalize_report(nc_ev, {"allow_control": False})
            self.assertFalse(rep["counts_for_gate"])
            self.assertTrue(any(r.startswith("native endpoint yields") for r in rep["gate_ineligible_reasons"]))
        # regardless of CLI flags: --no-metrics-api runs never count either
        _, ev, rep = run_scenario(no_metrics_api=True)
        self.assertEqual(rep["verdict"], "PASS", rep["failures"])
        self.assertFalse(rep["counts_for_gate"])

    def test_p1_1_identity_and_control_reasons(self) -> None:
        k3s = run_scenario(version=K3S_VERSION, allow_control=True, native=True)[1]
        self.assertFalse(h.finalize_report(k3s, {"allow_control": False})["counts_for_gate"], "non-RustKube identity never counts")
        self.assertFalse(h.finalize_report(native_pass_ev(), {"allow_control": True})["counts_for_gate"])

    def test_p1_2_raw_pod_metrics_must_be_the_live_metrics_server_pod(self) -> None:
        for bug in ("raw_pods_empty_item", "raw_pods_wrong_pod", "raw_pods_zero_cpu"):
            with self.subTest(bug):
                fc, ev, rep = run_scenario(bugs=(bug,))
                self.assertEqual(rep["verdict"], "FAIL")
                self.assertTrue(any("PodMetrics for the live metrics-server pod" in f for f in rep["failures"]), rep["failures"])
                self.assertEqual(set(fc.objs), set(PREREQ))
        self.assertFalse(h.pod_metrics_positive({}))
        self.assertFalse(h.pod_metrics_positive({"containers": []}))
        self.assertFalse(h.pod_metrics_positive({"containers": [{"usage": {"cpu": "5m"}}]}))
        self.assertTrue(h.pod_metrics_positive({"containers": [{"usage": {"cpu": "5m", "memory": "1Mi"}}]}))
        doc = {"items": [{}, {"metadata": {"name": "metrics-server-x", "namespace": "default"}, "containers": [{"usage": {"cpu": "5m", "memory": "1Mi"}}]}]}
        self.assertEqual(h.ms_pods_with_metrics(doc, {"metrics-server-x"}), [], "wrong namespace")

    def test_p1_2_outage_probe_covers_nodes_and_pods(self) -> None:
        _, ev, _ = run_scenario()
        sc = ev["checks"]["scale"]
        self.assertEqual((sc["down_nodes_http"], sc["down_pods_http"], sc["up_nodes_http"], sc["up_pods_http"]), (503, 503, 200, 200))
        for bug, needle in (("pods_local_fallback", f"{MGV}/pods with metrics-server at 0 replicas"), ("pods_stuck_after_scale", "did not recover after scaling back")):
            with self.subTest(bug):
                fc, _, rep = run_scenario(bugs=(bug,))
                self.assertEqual(rep["verdict"], "FAIL")
                self.assertTrue(any(needle in f for f in rep["failures"]), rep["failures"])
                self.assertEqual(set(fc.objs), set(PREREQ))

    def test_p1_3_identity_scoped_authz_happy_path(self) -> None:
        fc, ev, rep = run_scenario()
        az = ev["checks"]["authz"]
        self.assertEqual(az["scoped_user"], SCOPED)
        got = [(sp["path"], sp["http"], sp["sar_allowed"]) for sp in az["scoped"]]
        self.assertEqual(
            got,
            [(f"{MGV}/namespaces/kube-system/pods", 200, True), (f"{MGV}/pods", 403, False), (f"{MGV}/nodes", 403, False), (f"{MGV}/namespaces/{GNS}/pods", 403, False)],
        )
        self.assertTrue(az["scoped"][0]["ms_pod_served"])
        self.assertTrue(all(sp["forbidden_names_user"] for sp in az["scoped"][1:]))
        # the backend authorized the FORWARDED scoped identity itself
        self.assertIn((SCOPED, "pods", "kube-system", True), fc.backend_sars)
        sars = [b for m, p, _, b in fc.log if m == "POST" and p == SAR]
        self.assertEqual({b["spec"]["user"] for b in sars}, {SCOPED})
        self.assertIn(f"system:serviceaccounts:{GNS}", sars[0]["spec"]["groups"])

    def test_p1_3_backend_identity_bugs_fail(self) -> None:
        cases = {
            ("frontend_skips_authz", "privileged_forward"): "want 403: authorized for kube-system pods only",
            ("frontend_skips_authz", "backend_skips_authz"): "want 403: authorized for kube-system pods only",
            ("rolebinding_cluster_wide",): "want 403: authorized for kube-system pods only",
            ("backend_drops_namespace",): "(want 200) for",
            ("drop_forwarded_user",): "nodes -> HTTP 403",
            ("sar_always_allows",): "delegated SubjectAccessReview",
            ("ns_pods_empty",): "did not carry the live metrics-server pod",
        }
        for bugs, needle in cases.items():
            with self.subTest(bugs):
                fc, _, rep = run_scenario(bugs=bugs)
                self.assertEqual(rep["verdict"], "FAIL")
                self.assertTrue(any(needle in f for f in rep["failures"]), rep["failures"])
                self.assertEqual(set(fc.objs), set(PREREQ))

    def test_p1_3_backend_denies_when_front_proxy_does_not(self) -> None:
        # The front proxy lets everything through; the backend's delegated
        # authz on the forwarded identity still yields 403 naming that
        # identity: the gate accepts this (identity reached the backend).
        fc, ev, rep = run_scenario(bugs=("frontend_skips_authz",))
        self.assertEqual(rep["verdict"], "PASS", rep["failures"])
        self.assertIn((SCOPED, "nodes", "", False), fc.backend_sars)
        self.assertIn((DENIED, "nodes", "", False), fc.backend_sars)

    def test_p1_4_image_override_never_counts(self) -> None:
        pin = h.metrics_server_pin(h.load_json(h.VERSIONS_FILE))
        other = "registry.k8s.io/metrics-server/metrics-server:v0.8.0@sha256:" + "a" * 64
        m = h.image_meta(pin, other)
        self.assertEqual((m["version"], m["image"], m["image_overridden"], m["pinned_version"]), ("v0.8.0", other, True, "v0.9.1"))
        self.assertFalse(h.image_meta(pin, "")["image_overridden"])
        self.assertFalse(h.image_meta(pin, PIN_IMAGE)["image_overridden"], "explicitly passing the pin is not an override")
        rep = h.finalize_report(native_pass_ev(), {"allow_control": False, "metrics_server": m})
        self.assertEqual(rep["verdict"], "PASS")
        self.assertFalse(rep["counts_for_gate"])
        self.assertEqual(rep["metrics_server"]["version"], "v0.8.0")
        self.assertTrue(any("--image overrides" in r for r in rep["gate_ineligible_reasons"]))


class TestR2SharedClusterSafety(unittest.TestCase):
    """Astra R1 P1-5 .. P1-10."""

    def test_p1_5_scale_is_pinned_to_uid_and_resource_version(self) -> None:
        fc, ev, rep = run_scenario()
        puts = [b for m, p, _, b in fc.log if m == "PUT" and p == SCALE]
        self.assertEqual(len(puts), 2)
        dep_uid = next(r["uid"] for r in ev["owned"] if r["path"] == DEPLOY)
        for b in puts:
            self.assertEqual(b["metadata"]["uid"], dep_uid)
            self.assertTrue(b["metadata"]["resourceVersion"])

    def test_p1_5_replacement_deployment_is_never_scaled(self) -> None:
        fc, ev, rep = run_scenario(bugs=("swap_deploy_at_scale",))
        self.assertEqual(rep["verdict"], "FAIL")
        d = fc.objs[DEPLOY]
        self.assertEqual((d["metadata"]["uid"], d["spec"]["replicas"]), ("replacement-uid", 1))
        self.assertTrue(any("no longer the one this run created" in f for f in rep["failures"]), rep["failures"])

    def test_p1_5_scale_conflict_is_retried_after_recheck(self) -> None:
        fc, ev, rep = run_scenario(bugs=("scale_conflict_once",))
        self.assertEqual(rep["verdict"], "PASS", rep["failures"])
        self.assertEqual(sum(1 for m, p, _, _ in fc.log if m == "PUT" and p == SCALE), 3)

    def test_p1_6_deletes_pin_uid_and_resource_version(self) -> None:
        fc, ev, _ = run_scenario()
        for m, p, _, b in fc.log:
            if m == "DELETE":
                self.assertTrue(b["preconditions"]["uid"] and b["preconditions"]["resourceVersion"], p)

    def test_p1_6_object_that_loses_its_token_before_delete_survives(self) -> None:
        fc, ev, rep = run_scenario(bugs=(f"untoken_at_delete:{SERVICE}",))
        self.assertIn(SERVICE, fc.objs, "an object that lost its token between GET and DELETE must never be deleted")
        self.assertEqual(rep["verdict"], "FAIL")
        self.assertTrue(any(f"{SERVICE} no longer carries" in f for f in rep["failures"]))
        self.assertEqual(sum(1 for m, p, _, _ in fc.log if m == "DELETE" and p == SERVICE), 1)

    def test_p1_6_delete_conflict_retried_after_recheck(self) -> None:
        fc, _, rep = run_scenario(bugs=(f"delete_conflict_once:{SERVICE}",))
        self.assertEqual(rep["verdict"], "PASS", rep["failures"])
        self.assertEqual(set(fc.objs), set(PREREQ))

    def test_p1_7_unique_namespace_and_stale_fixed_namespace_is_ignored(self) -> None:
        self.assertEqual(h.gate_ns(RUN), GNS)
        fc, _, rep = run_scenario(bugs=("stale_fixed_ns",))
        self.assertEqual(rep["verdict"], "PASS", rep["failures"])
        self.assertIn("/api/v1/namespaces/rk-metrics-server-gate", fc.objs)

    def test_p1_7_namespace_with_foreign_child_is_preserved(self) -> None:
        for bug in (f"race:{GATE_NS_PATH}/serviceaccounts/metrics-denied", "foreign_child_in_ns"):
            with self.subTest(bug):
                fc, ev, rep = run_scenario(bugs=(bug,))
                self.assertEqual(rep["verdict"], "FAIL")
                self.assertIn(GATE_NS_PATH, fc.objs)
                self.assertNotIn(("DELETE", GATE_NS_PATH), fc.writes())
                self.assertTrue(any("preserved (NOT cascade-deleted)" in f for f in rep["failures"]), rep["failures"])
                self.assertNotIn(f"{GATE_NS_PATH}/serviceaccounts/metrics-reader", fc.objs, "our own children are still removed")

    def test_p1_7_controller_objects_are_not_foreign(self) -> None:
        fc = FakeCluster(FakeClock())
        fc.objs[GATE_NS_PATH] = {"metadata": {"name": GNS}}
        fc.objs[f"{GATE_NS_PATH}/serviceaccounts/default"] = {"metadata": {"name": "default"}}
        fc.objs[f"{GATE_NS_PATH}/configmaps/kube-root-ca.crt"] = {"metadata": {"name": "kube-root-ca.crt"}}
        fc.objs[f"{GATE_NS_PATH}/serviceaccounts/mine"] = {"metadata": {"name": "mine", "labels": {RUNKEY: RUN}, "annotations": {RUNKEY: RUN}}}
        self.assertEqual(h.foreign_children(fc, GNS, RUN), [])
        fc.objs[f"{GATE_NS_PATH}/secrets/x"] = {"metadata": {"name": "x", "labels": {RUNKEY: RUN}}}
        self.assertEqual(h.foreign_children(fc, GNS, RUN), ["secrets/x"], "label without annotation is not ours")

    def test_p1_8_lost_create_response_is_reconciled_and_torn_down(self) -> None:
        fc, ev, rep = run_scenario(bugs=(f"lost:{DEPLOY}",))
        self.assertEqual(rep["verdict"], "PASS", rep["failures"])
        self.assertEqual(set(fc.objs), set(PREREQ))
        self.assertEqual(next(r["mode"] for r in ev["owned"] if r["path"] == DEPLOY), "created")

    def test_p1_8_late_commit_is_found_by_teardown(self) -> None:
        fc, ev, rep = run_scenario(bugs=(f"late:{DEPLOY}",))
        self.assertEqual(rep["verdict"], "FAIL")
        self.assertNotIn(DEPLOY, fc.objs, "a POST that committed after a lost response must still be torn down")
        act = next(a for a in ev["teardown"]["actions"] if a["path"] == DEPLOY)
        self.assertEqual((act["action"], act.get("reconciled")), ("deleted", True))

    def test_p1_8_pending_create_recorded_before_dispatch(self) -> None:
        clock = FakeClock()
        fc = FakeCluster(clock)
        seen: list[int] = []
        owned: list[dict[str, Any]] = []
        orig = fc.handle

        def spy(method: str, path: str, body: Any, user: str | None) -> tuple[int, Any]:
            if method == "POST":
                seen.append(len(owned))
            return orig(method, path, body, user)

        fc.handle = spy  # type: ignore[method-assign]
        opts = h.GateOptions(image=PIN_IMAGE, run_id=RUN, clock=clock)
        plan = h.build_plan(PIN_IMAGE, RUN)
        h.claim(h.Ctx(api=fc, top=fc.top, opts=opts), plan, {"apiservice": "absent"}, owned)
        self.assertEqual(seen, list(range(1, len(plan) + 1)), "each record exists before its POST is sent")

    def test_p1_8_lost_takeover_response_is_reconciled_and_restored(self) -> None:
        fc, ev, rep = run_scenario(native=True, require_native_yield=True, bugs=(f"lost:{APISVC}",))
        self.assertEqual(rep["verdict"], "PASS", rep["failures"])
        self.assertEqual(fc.objs[APISVC]["spec"], NATIVE_SPEC)
        self.assertEqual(fc.objs[APISVC]["metadata"]["labels"], NATIVE_LABELS)

    def test_p1_9_restore_only_taken_over_fields_and_retry_conflict(self) -> None:
        fc, ev, rep = run_scenario(native=True, require_native_yield=True, bugs=("apiservice_conflict_once",))
        self.assertEqual(rep["verdict"], "PASS", rep["failures"])
        a = fc.objs[APISVC]
        self.assertEqual(a["metadata"]["labels"], {**NATIVE_LABELS, "team": "observability"}, "concurrent label survives")
        self.assertEqual(a["metadata"]["annotations"], {**NATIVE_ANNOTATIONS, "example.com/concurrent": "edit"})
        self.assertEqual(a["spec"], NATIVE_SPEC)
        act = next(x for x in ev["teardown"]["actions"] if x["path"] == APISVC)
        self.assertEqual((act["action"], act["attempts"]), ("restored-native", 2))

    def test_p1_9_restore_body_unit(self) -> None:
        native = {"metadata": {"uid": "u", "labels": {"a": "1", "k8s-app": "old"}}, "spec": {"group": "g"}}
        stock = {"metadata": {"labels": {"k8s-app": "metrics-server"}}, "spec": {"service": {"name": "x"}}}
        fields = h.takeover_fields(native, stock)
        self.assertEqual(fields["labels"], {"k8s-app": "old", RUNKEY: None})
        cur = {"metadata": {"uid": "u", "resourceVersion": "9", "labels": {"a": "1", "k8s-app": "metrics-server", RUNKEY: RUN, "new": "x"}, "annotations": {RUNKEY: RUN, "n": "y"}, "managedFields": [1]}, "spec": {"service": {}}}
        body = h.restore_body(fields, cur)
        self.assertEqual(body["metadata"]["labels"], {"a": "1", "k8s-app": "old", "new": "x"})
        self.assertEqual(body["metadata"]["annotations"], {"n": "y"})
        self.assertEqual((body["metadata"]["resourceVersion"], body["spec"]), ("9", {"group": "g"}))
        self.assertNotIn("managedFields", body["metadata"])

    def test_p1_9_restore_gives_up_only_after_retries_and_keeps_backend(self) -> None:
        fc, ev, rep = run_scenario(native=True, require_native_yield=True, bugs=("restore_always_conflicts",))
        self.assertEqual(rep["verdict"], "FAIL")
        act = next(x for x in ev["teardown"]["actions"] if x["path"] == APISVC)
        self.assertEqual((act["action"], act["attempts"]), ("restore-failed", h.WRITE_RETRIES))
        self.assertEqual(sum(1 for m, p, _, b in fc.log if m == "PUT" and p == APISVC and not b["spec"].get("service")), h.WRITE_RETRIES)
        self.assertTrue(all(x["action"] == "kept-backend" for x in ev["teardown"]["actions"][1:]), "backend kept while the APIService still routes to it")
        self.assertIn(SERVICE, fc.objs)

    def test_p1_10_restore_readback_is_exact(self) -> None:
        for bug, key in (("restore_new_uid", "original_uid"), ("restore_spec_drift", "spec_exact"), ("restore_keeps_annotation", "run_annotation_removed")):
            with self.subTest(bug):
                fc, ev, rep = run_scenario(native=True, require_native_yield=True, bugs=(bug,))
                self.assertEqual(rep["verdict"], "FAIL")
                self.assertIs(ev["teardown"]["native_resumed"][key], False)
                self.assertEqual(rep["exit_criteria"]["native endpoint yields and resumes cleanly"], "failed")
                self.assertFalse(rep["counts_for_gate"])

    def test_p1_10_restored_exactly_unit(self) -> None:
        fields = {"uid": "u", "spec": dict(NATIVE_SPEC), "labels": {RUNKEY: None, "k8s-app": None}, "annotations": {RUNKEY: None}}
        good = {"metadata": {"uid": "u", "labels": {}, "annotations": {}}, "spec": dict(NATIVE_SPEC)}
        self.assertTrue(all(h.restored_exactly(good, fields).values()))
        for mut in (
            lambda d: d["metadata"].update(uid="v"),
            lambda d: d["spec"].update(groupPriorityMinimum=1000),
            lambda d: d["spec"].update(service={"name": "metrics-server", "namespace": "kube-system"}),
            lambda d: d["metadata"]["labels"].update({RUNKEY: RUN}),
            lambda d: d["metadata"]["annotations"].update({RUNKEY: RUN}),
            lambda d: d["metadata"]["labels"].update({"k8s-app": "metrics-server"}),
        ):
            bad = copy.deepcopy(good)
            mut(bad)
            self.assertFalse(all(h.restored_exactly(bad, fields).values()))


class TestR2HostAndReport(unittest.TestCase):
    """Astra R1 P1-11 .. P1-14."""

    def test_p1_11_signal_handler_raises_unless_deferred(self) -> None:
        st = h.SignalState()
        with self.assertRaises(h.Interrupted):
            st.handler(signal.SIGTERM)
        with st.deferred():
            st.handler(signal.SIGINT)  # recorded, not raised
        self.assertEqual(st.received, [signal.SIGTERM, signal.SIGINT])
        self.assertFalse(issubclass(h.Interrupted, Exception), "except Exception must never swallow a cancellation")

    def test_p1_11_cancellation_still_tears_down_and_fails(self) -> None:
        fc, ev, rep = run_scenario(native=True, require_native_yield=True, bugs=("interrupt_in_top",))
        self.assertEqual(rep["verdict"], "FAIL")
        self.assertFalse(rep["counts_for_gate"])
        self.assertIn("run cancelled by SIGTERM", rep["gate_ineligible_reasons"])
        self.assertEqual(fc.objs[APISVC]["spec"], NATIVE_SPEC)
        self.assertEqual(set(fc.objs), set(PREREQ) | {APISVC})

    def test_p1_11_install_restores_previous_handlers(self) -> None:
        st = h.SignalState()
        before = signal.getsignal(signal.SIGTERM)
        prev = st.install()
        try:
            self.assertEqual(signal.getsignal(signal.SIGTERM), st.handler)
        finally:
            for sig, hd in prev.items():
                signal.signal(sig, hd)
        self.assertEqual(signal.getsignal(signal.SIGTERM), before)

    def test_p1_11_process_group_is_stopped_and_verified(self) -> None:
        self.assertTrue(p_process_group_cleared(h))

    def test_p1_11_runtime_dir_kept_while_group_alive(self) -> None:
        self.assertTrue(p_runtime_kept_while_group_alive(h))

    def test_p1_12_mountinfo_parsing_is_raw_bytes_and_fail_closed(self) -> None:
        raw = mountinfo_line(b"/w/run\\040dir/sub") + mountinfo_line(b"/w/\\377bin") + mountinfo_line(b"/proc")
        self.assertEqual(h.parse_mount_points(raw), [b"/w/run dir/sub", b"/w/\xffbin", b"/proc"])
        self.assertEqual(h.parse_mount_points(b"shm /w/a\\011b tmpfs rw 0 0\n", "mounts"), [b"/w/a\tb"])
        for bad in (
            b"",
            mountinfo_line(b"/x")[:-1],
            b"1 2 3:4 / /mnt rw\n",
            b"30 1 0:5 / /mnt rw - tmpfs\n",
            b"30 1 0:5 /  /mnt rw - tmpfs tmpfs rw\n",
            mountinfo_line(b"/bad\\9esc"),
            mountinfo_line(b"relative"),
            mountinfo_line(b"/x") + b"\n",
        ):
            with self.assertRaises(h.GateError, msg=bad):
                h.parse_mount_points(bad)
        with self.assertRaises(h.GateError):
            h.read_mount_points(pathlib.Path("/nonexistent/mountinfo"))
        self.assertTrue(h.parse_mount_points(pathlib.Path("/proc/self/mountinfo").read_bytes()) if pathlib.Path("/proc/self/mountinfo").exists() else True)

    def test_p1_12_mounts_beneath_compares_literal_and_resolved_bytes(self) -> None:
        pts = [b"/w/run dir/sub", b"/w/runner", b"/w/\xffbin/m"]
        self.assertEqual(h.mounts_beneath(pathlib.Path("/w/run dir"), pts), ["/w/run dir/sub"])
        self.assertEqual(h.mounts_beneath(pathlib.Path("/w/run"), pts), [])
        self.assertEqual(h.mounts_beneath(pathlib.Path(os.fsdecode(b"/w/\xffbin")), pts), [os.fsdecode(b"/w/\xffbin/m")])
        self.assertTrue(p_realpath_mount_detected(h))
        with self.assertRaises(h.GateError):
            h.mounts_beneath(pathlib.Path("/"), pts)

    def test_p1_12_safe_rmtree_refusals(self) -> None:
        self.assertTrue(p_rmtree_refuses_unreadable_mounts(h))
        self.assertTrue(p_rmtree_refuses_swapped_dir(h))
        with tempfile.TemporaryDirectory() as td:
            mi = pathlib.Path(td) / "mountinfo"
            mi.write_bytes(mountinfo_line(b"/proc"))
            d = h.make_pinned_tempdir("x-", pathlib.Path(td))
            real = pathlib.Path(td) / "real"
            os.rename(d.path, real)
            os.symlink(real, d.path)
            self.assertTrue(h.safe_rmtree(d, mi), "a symlink at the pinned path is refused")
            self.assertTrue(real.is_dir())
            self.assertTrue(h.safe_rmtree(h.PinnedDir(pathlib.Path(td) / "gone", 0, 0), mi), "an unopened pin can prove nothing")
        with tempfile.TemporaryDirectory() as td:
            os.symlink(td, pathlib.Path(td) / "link")
            with self.assertRaises(h.GateError):
                h.pin_dir(pathlib.Path(td) / "link")

    def test_p1_13_report_out_is_private_atomic_and_refuses_symlinks(self) -> None:
        self.assertTrue(p_report_refuses_symlink(h))
        self.assertTrue(p_report_mode_0600(h))
        with tempfile.TemporaryDirectory() as td:
            dest = pathlib.Path(td) / "r.json"
            dest.write_text("old", encoding="utf-8")
            os.chmod(dest, 0o644)
            ino = dest.stat().st_ino
            h.write_report(str(dest), "{}\n")
            self.assertEqual(dest.read_text(encoding="utf-8"), "{}\n")
            self.assertEqual(stat.S_IMODE(dest.stat().st_mode), 0o600)
            self.assertNotEqual(dest.stat().st_ino, ino, "replaced via rename, not rewritten in place")
            self.assertEqual(sorted(os.listdir(td)), ["r.json"], "no temp file left behind")
            os.mkdir(pathlib.Path(td) / "dir")
            with self.assertRaises(h.GateError):
                h.write_report(str(pathlib.Path(td) / "dir"), "{}")

    def test_p1_13_main_refuses_symlinked_report_out(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            target = pathlib.Path(td) / "victim"
            target.write_text("keep", encoding="utf-8")
            link = pathlib.Path(td) / "report.json"
            os.symlink(target, link)
            fake = {"verdict": "PASS", "counts_for_gate": False}
            with mock.patch.object(h, "run_local", return_value=fake), mock.patch("sys.stdout", new=io.StringIO()), mock.patch("sys.stderr", new=io.StringIO()):
                rc = h.main(["--kubeconfig", "k", "--report-out", str(link)])
            self.assertEqual(rc, 1)
            self.assertEqual(target.read_text(encoding="utf-8"), "keep")
            self.assertTrue(link.is_symlink())

    def test_p1_14_native_snapshot_never_reaches_the_report(self) -> None:
        fc, ev, rep = run_scenario(native=True, require_native_yield=True)
        text = json.dumps(rep)
        for needle in ("TOPSECRET", "native_snapshot", "example.com/"):
            self.assertNotIn(needle, text)
        self.assertEqual(rep["evidence"]["preflight"]["native_summary"]["uid"], "native-uid")
        self.assertTrue(p_preflight_allowlist(h))
        self.assertTrue(p_toplevel_allowlist(h))

    def test_p1_14_stderr_and_argv_redaction(self) -> None:
        self.assertTrue(p_stderr_redacted(h))
        self.assertTrue(p_report_redacted(h))
        _, ev, rep = run_scenario()
        down = ev["checks"]["scale"]["down_top_cmd"]
        self.assertIn("Metrics API not available", down["stderr_tail"])
        text = json.dumps(rep)
        for needle in ("SECRETVALUE", "/secret/kubeconfig/path", "Bearer tok"):
            self.assertNotIn(needle, text)
        self.assertIn(f"{MGV}/nodes", text, "Kubernetes API paths are kept")
        self.assertEqual(h.redact_args(["--kubeconfig=/a/b", "--token", "t", "top", "--token=x"]), ["--kubeconfig=<redacted>", "--token", "<redacted>", "top"])
        self.assertEqual(h.redact_text("see ~/.kube/config and /etc/x and https://h:6443/apis/x"), "see <path> and <path> and https://h:6443/apis/x")


class TestR3P1Blockers(unittest.TestCase):
    """Astra R2 P1-1 .. P1-11."""

    # --- R2 P1-1: backend-originated identity-forwarding evidence ------------
    def test_r2_p1_1_privileged_forward_never_counts_with_or_without_observer(self) -> None:
        # With backend observer: privileged_forward (even when frontend authorizes!) FAILS and never counts.
        fc, ev, rep = run_scenario(native=True, require_native_yield=True, bugs=("privileged_forward",), observe_forwarding=True)
        self.assertEqual(rep["verdict"], "FAIL")
        self.assertFalse(rep["counts_for_gate"])
        self.assertEqual(rep["exit_criteria"]["front-proxy identity forwarding"], "failed")
        self.assertTrue(any("wrong forwarded identity" in f for f in rep["failures"]), rep["failures"])
        self.assertEqual(ev["checks"]["authz"]["identity_forwarding"]["mismatched_users"], ["system:kube-aggregator"])

        # Without backend observer: privileged_forward (and even a clean run!) marks forwarding unproven and counts_for_gate=False.
        for bugs in (("privileged_forward",), ()):
            with self.subTest(bugs=bugs):
                _, ev2, rep2 = run_scenario(native=True, require_native_yield=True, bugs=bugs, observe_forwarding=False)
                self.assertEqual(rep2["exit_criteria"]["front-proxy identity forwarding"], "unproven")
                self.assertFalse(rep2["counts_for_gate"])
                self.assertTrue(any("front-proxy identity forwarding: unproven" in r for r in rep2["gate_ineligible_reasons"]))
                self.assertEqual(ev2["checks"]["authz"]["identity_forwarding"]["state"], "unproven")

        # Backend skips authz (even when frontend authorizes): no backend SAR observed -> unproven, never counts.
        _, _, rep3 = run_scenario(native=True, require_native_yield=True, bugs=("backend_skips_authz",), observe_forwarding=True)
        self.assertEqual(rep3["exit_criteria"]["front-proxy identity forwarding"], "unproven")
        self.assertFalse(rep3["counts_for_gate"])

    def test_r2_p1_1_audit_log_observer_and_server_argv(self) -> None:
        review = {"user": SCOPED, "groups": sa_groups(SCOPED), "resourceRequest": True, "verb": "list", "apiGroup": "metrics.k8s.io",
                  "resource": "pods", "subresource": "", "namespace": "kube-system", "name": "", "path": "", "allowed": True}
        backend = audit_line(10, MS_SA, "create", "authorization.k8s.io", "subjectaccessreviews", "", "allow", 201, review)
        front = audit_line(11, SCOPED, "list", "metrics.k8s.io", "pods", "kube-system", "allow", 200)
        with tempfile.TemporaryDirectory() as td:
            log_path = pathlib.Path(td) / "audit.jsonl"
            # A pre-existing matching pair MUST be ignored after snapshot().
            log_path.write_text(json.dumps(backend) + "\n" + json.dumps(front) + "\n", encoding="utf-8")
            obs = h.AuditLogForwardingObserver(log_path)
            cur = obs.snapshot()
            self.assertEqual(obs.records_since(cur), [])
            win = lambda: h.judge_forwarding_window(obs.records_since(cur), SCOPED, "pods", "kube-system", "list", True)  # noqa: E731
            self.assertEqual(win()["state"], "unproven")
            # The harness's own (admin) review, and a metrics-server review WITHOUT a
            # recorded subject (a server predating `accessReview`) never prove anything.
            admin = copy.deepcopy(backend)
            admin["user"]["username"] = "admin"
            bare = copy.deepcopy(backend)
            del bare["accessReview"]
            with open(log_path, "a", encoding="utf-8") as fh:
                for rec in (admin, bare, front):
                    fh.write(json.dumps(rec) + "\n")
            self.assertEqual(win()["state"], "unproven")
            self.assertEqual(win()["backend_reviews_without_subject"], 1)
            # The real pair (backend review BEFORE the front-end record), plus an
            # undecodable / truncated line -> proven.
            b2, f2 = copy.deepcopy(backend), copy.deepcopy(front)
            b2["seq"], f2["seq"] = 20, 21
            with open(log_path, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(b2) + "\n" + "{not json\n" + json.dumps(f2) + "\n")
            res = win()
            self.assertEqual(res["state"], "proven", res)
            self.assertEqual(res["unparseable"], 1)
            # A review naming another identity -> failed.
            cur = obs.snapshot()
            bad = copy.deepcopy(b2)
            bad["seq"], bad["accessReview"]["user"] = 30, "system:kube-aggregator"
            with open(log_path, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(bad) + "\n")
            res2 = win()
            self.assertEqual((res2["state"], res2["mismatched_users"]), ("failed", ["system:kube-aggregator"]))
            # A shrunk/replaced log (cursor past EOF) and a missing file yield nothing.
            self.assertEqual(obs.records_since(10**9), [])
            missing_obs = h.AuditLogForwardingObserver(pathlib.Path(td) / "no-such.jsonl")
            self.assertEqual(missing_obs.snapshot(), -1)
            self.assertEqual(missing_obs.records_since(0), [])
        argv = h.server_argv(pathlib.Path("/b"), {**TestNodeLocalAndCli.RUN_INFO, "audit_log": pathlib.Path("/w/audit.jsonl")}, False)
        self.assertIn("--audit-log", argv)
        self.assertEqual(argv[argv.index("--audit-log") + 1], "/w/audit.jsonl")

    # --- R2 P1-2: every item in scoped kube-system pod-metrics has namespace == kube-system
    def test_r2_p1_2_scoped_rejects_leaked_foreign_namespace_pod(self) -> None:
        fc, ev, rep = run_scenario(native=True, require_native_yield=True, bugs=("scoped_leaks_foreign_pod",))
        self.assertEqual(rep["verdict"], "FAIL")
        self.assertFalse(rep["counts_for_gate"])
        self.assertTrue(any("leaked pod metrics outside namespace kube-system" in f and "default" in f for f in rep["failures"]), rep["failures"])
        self.assertFalse(ev["checks"]["authz"]["scoped"][0]["all_items_in_namespace"])
        self.assertEqual(ev["checks"]["authz"]["scoped"][0]["foreign_namespaces"], ["default"])
        self.assertEqual(set(fc.objs), set(PREREQ) | {APISVC})
        # Unit checks on all_items_in_namespace
        self.assertEqual(h.all_items_in_namespace({"items": [{"metadata": {"namespace": "kube-system"}}]}, "kube-system"), (True, []))
        self.assertEqual(h.all_items_in_namespace({"items": [{"metadata": {"namespace": "kube-system"}}, {"metadata": {}}]}, "kube-system"), (False, ["<missing>"]))
        self.assertEqual(h.all_items_in_namespace({"items": "bad"}, "kube-system"), (False, ["<invalid-list>"]))

    # --- R2 P1-3: probe BOTH native /nodes AND /pods before, during outage, and after restore
    def test_r2_p1_3_native_probes_nodes_and_pods_all_three_phases(self) -> None:
        _, ev, rep = run_scenario(native=True, require_native_yield=True)
        self.assertEqual(rep["verdict"], "PASS", rep["failures"])
        self.assertEqual(ev["preflight"]["native_pods_status_before"], 200)
        self.assertEqual(ev["checks"]["scale"]["down_pods_http"], 503)
        self.assertEqual(ev["teardown"]["native_resumed"]["pods_http"], 200)
        for bug in ("native_pods_down_before", "pods_local_fallback", "native_pods_no_resume"):
            with self.subTest(bug=bug):
                _, _, rep_bad = run_scenario(native=True, require_native_yield=True, bugs=(bug,))
                self.assertEqual(rep_bad["verdict"], "FAIL")
                self.assertEqual(rep_bad["exit_criteria"]["native endpoint yields and resumes cleanly"], "failed")
                self.assertFalse(rep_bad["counts_for_gate"])

    # --- R2 P1-4: discovery-based foreign-resource preservation (normal + pending-create ns)
    def test_r2_p1_4_preserves_namespace_for_any_discovered_foreign_resource_or_incomplete_discovery(self) -> None:
        for bug, needle in (
            ("foreign_pvc_in_ns", "persistentvolumeclaims/data-0"),
            ("foreign_job_in_ns", "batch/jobs/batch-1"),
            ("foreign_cr_in_ns", "example.com/widgets/w-1"),
            ("discovery_api_500", "discovery /api failed"),
            ("discovery_apis_500", "discovery /apis failed"),
            ("discovery_batch_500", "discovery /apis/batch/v1 failed"),
            ("list_jobs_500", "batch/jobs: unreadable"),
        ):
            with self.subTest(bug=bug):
                fc, _, rep = run_scenario(bugs=(bug,))
                self.assertEqual(rep["verdict"], "FAIL")
                self.assertFalse(rep["counts_for_gate"])
                self.assertIn(GATE_NS_PATH, fc.objs)
                self.assertNotIn(("DELETE", GATE_NS_PATH), fc.writes())
                self.assertTrue(any(needle in f for f in rep["failures"]), rep["failures"])

    def test_r2_p1_4_pending_create_adopted_namespace_also_preserves_foreign_resources(self) -> None:
        # Namespace create response lost, commits late, and holds a foreign CustomResource -> MUST preserve!
        fc, ev, rep = run_scenario(bugs=(f"late:{GATE_NS_PATH}", "foreign_cr_in_ns"))
        self.assertEqual(rep["verdict"], "FAIL")
        self.assertIn(GATE_NS_PATH, fc.objs)
        self.assertNotIn(("DELETE", GATE_NS_PATH), fc.writes())
        act = next(a for a in ev["teardown"]["actions"] if a["path"] == GATE_NS_PATH)
        self.assertEqual((act["action"], act.get("reconciled")), ("preserved-namespace", True))
        # Also when adopted after multiple polls (late3) with foreign CR:
        fc2, ev2, _ = run_scenario(bugs=(f"late3:{GATE_NS_PATH}", "foreign_cr_in_ns"))
        self.assertIn(GATE_NS_PATH, fc2.objs)
        self.assertNotIn(("DELETE", GATE_NS_PATH), fc2.writes())
        act2 = next(a for a in ev2["teardown"]["actions"] if a["path"] == GATE_NS_PATH)
        self.assertEqual((act2["action"], act2.get("reconciled")), ("preserved-namespace", True))

    # --- R2 P1-5: live APIService read-back before deleting Service/Deployment backend
    def test_r2_p1_5_preserves_backend_when_live_apiservice_still_targets_it(self) -> None:
        # Concurrent annotation/label removal -> skipped-not-ours while APIService still points to kube-system/metrics-server
        fc, ev, rep = run_scenario(bugs=(f"untoken_at_delete:{APISVC}",))
        self.assertEqual(rep["verdict"], "FAIL")
        self.assertFalse(rep["counts_for_gate"])
        self.assertIn(SERVICE, fc.objs)
        self.assertIn(DEPLOY, fc.objs)
        self.assertNotIn(("DELETE", SERVICE), fc.writes())
        self.assertNotIn(("DELETE", DEPLOY), fc.writes())
        self.assertIn("teardown is unclean", rep["gate_ineligible_reasons"])

        # Accepted-but-not-yet-complete DELETE (HTTP 202) while APIService still references kube-system/metrics-server
        fc2, ev2, rep2 = run_scenario(bugs=("apiservice_delete_202_stuck",))
        self.assertEqual(rep2["verdict"], "FAIL")
        self.assertFalse(rep2["counts_for_gate"])
        self.assertIn(SERVICE, fc2.objs)
        self.assertIn(DEPLOY, fc2.objs)
        self.assertNotIn(("DELETE", SERVICE), fc2.writes())
        self.assertNotIn(("DELETE", DEPLOY), fc2.writes())
        api_act = next(a for a in ev2["teardown"]["actions"] if a["path"] == APISVC)
        self.assertEqual(api_act["action"], "delete-incomplete")

        # Async 202 DELETE that finishes within deadline still tears down cleanly
        fc3, _, rep3 = run_scenario(bugs=("apiservice_delete_202_then_gone",))
        self.assertEqual(rep3["verdict"], "PASS", rep3["failures"])
        self.assertEqual(set(fc3.objs), set(PREREQ))

    # --- R2 P1-6: uncertain writes stay under reconciliation through teardown deadline
    def test_r2_p1_6_uncertain_writes_reconciled_until_deadline_or_reported_unresolved(self) -> None:
        # Commits on the 4th GET (after 2 teardown polls) -> caught and deleted!
        fc, ev, rep = run_scenario(bugs=(f"late3:{DEPLOY}",))
        self.assertEqual(rep["verdict"], "FAIL")
        self.assertNotIn(DEPLOY, fc.objs, "late commit arriving during teardown window must be caught and deleted")
        act = next(a for a in ev["teardown"]["actions"] if a["path"] == DEPLOY)
        self.assertEqual((act["action"], act.get("reconciled")), ("deleted", True))

        # Never commits -> keeps polling through teardown deadline, NEVER marked never-created, reported as explicit failure!
        fc2, ev2, rep2 = run_scenario(bugs=(f"lost_never_commits:{DEPLOY}",))
        self.assertEqual(rep2["verdict"], "FAIL")
        self.assertFalse(rep2["counts_for_gate"])
        act2 = next(a for a in ev2["teardown"]["actions"] if a["path"] == DEPLOY)
        self.assertEqual(act2["action"], "unresolved-create")
        self.assertGreaterEqual(ev2["teardown"]["verify_elapsed_s"], 30.0)
        self.assertTrue(any("uncertain create" in f for f in rep2["failures"]), rep2["failures"])

    # --- R2 P1-7: WorkDirPin open FD + mnt_id + dir_fd removal + child refusal keeps parent
    def test_r2_p1_7_child_refusal_keeps_enclosing_workdir_and_blocks_same_dev_bind_mount(self) -> None:
        self.assertTrue(p_r2_p1_7_child_refusal_keeps_work(h))
        self.assertTrue(p_r2_p1_7_same_dev_bind_mount_refused(h))
        with tempfile.TemporaryDirectory() as td:
            mi = pathlib.Path(td) / "mountinfo"
            mi.write_bytes(mountinfo_line(b"/proc"))
            pin = h.make_pinned_tempdir("pin-", pathlib.Path(td))
            self.assertGreaterEqual(pin.fd, 0)
            self.assertGreaterEqual(pin.mnt_id, 0)
            self.assertEqual(h.read_fd_mnt_id(pin.fd), pin.mnt_id)
            (pin.path / "sub").mkdir()
            (pin.path / "sub" / "f.txt").write_text("ok", encoding="utf-8")
            self.assertEqual(h.remove_pinned_tree(pin, mi), [])
            self.assertFalse(pin.path.exists())
            self.assertEqual(pin.fd, -1, "FD closed only after verified unlinking")
            # Malformed/missing fdinfo fails closed
            with self.assertRaises(h.GateError):
                h.read_fd_mnt_id(999999, pathlib.Path(td))

    # --- R2 P1-8: cg_parent recorded ONLY after mkdir(exist_ok=False) succeeds
    def test_r2_p1_8_existing_cgroup_never_removed_on_file_exists_error(self) -> None:
        self.assertTrue(p_r2_p1_8_existing_cgroup_untouched(h))
        with tempfile.TemporaryDirectory() as td:
            mi = pathlib.Path(td) / "mountinfo"
            mi.write_bytes(mountinfo_line(b"/proc"))
            cl = object.__new__(h.NodeLocalCluster)
            cl.teardown, cl.proc, cl.cd, cl.log_fh, cl.prev_ip_fwd, cl.rt_dir = {}, None, None, None, None, None
            cl.cg_root, cl.cg_parent, cl.mountinfo, cl.launch_in_progress = pathlib.Path(td), None, mi, False
            pin = cl.create_owned_cgroup("fresh-cg")
            self.assertIs(cl.cg_parent, pin)
            self.assertGreaterEqual(pin.fd, 0)
            (pin.path / "child-cg").mkdir()
            (pin.path / "child-cg" / "leaf").mkdir()
            res = cl.stop()
            self.assertNotIn("cgroup_error", res)
            self.assertFalse(pin.path.exists())
            self.assertEqual(pin.fd, -1)

    # --- R2 P1-9: defer signals across Popen + self.proc assignment
    def test_r2_p1_9_signal_during_popen_still_stops_process_group(self) -> None:
        self.assertTrue(p_r2_p1_9_signal_during_popen_stops_group(h))
        # Also verify launch_in_progress with proc=None is never treated as group_clear
        with tempfile.TemporaryDirectory() as td:
            mi = pathlib.Path(td) / "mountinfo"
            mi.write_bytes(mountinfo_line(b"/proc"))
            cl = object.__new__(h.NodeLocalCluster)
            cl.teardown, cl.proc, cl.cd, cl.log_fh, cl.prev_ip_fwd, cl.cg_parent = {}, None, None, None, None, None
            cl.rt_dir, cl.mountinfo, cl.launch_in_progress = h.make_pinned_tempdir("rkmsa-", pathlib.Path(td)), mi, True
            try:
                res = cl.stop()
                self.assertIs(res.get("process_group_clear"), False)
                self.assertIn("runtime_dir_error", res)
                self.assertTrue(cl.rt_dir.path.is_dir())
            finally:
                cl.rt_dir.close()

    # --- R2 P1-10: re-check deferred cancellation AFTER write_report
    def test_r2_p1_10_signal_during_write_report_emits_fail_and_nonzero(self) -> None:
        self.assertTrue(p_r2_p1_10_signal_during_write_report(h))

    # --- R2 P1-11: allowlisted status errors never leak raw cluster objects
    def test_r2_p1_11_takeover_and_create_errors_never_leak_cluster_metadata(self) -> None:
        self.assertTrue(p_r2_p1_11_takeover_error_no_secret_leak(h))
        self.assertTrue(p_r2_p1_11_create_error_no_secret_leak(h))
        self.assertEqual(
            h.safe_status_summary({"kind": "Status", "status": "Failure", "reason": "Forbidden", "code": 403, "message": "TOPSECRET"}),
            "status='Failure', reason='Forbidden', code=403",
        )
        self.assertEqual(h.safe_status_summary({"kind": "APIService", "metadata": {"annotations": {"x": "TOPSECRET"}}}), "kind='APIService'")
        self.assertEqual(h.safe_status_summary("raw secret body"), "non-object response")


class TestHttpAndKubeconfig(unittest.TestCase):
    def test_http_api_request_and_token_views(self) -> None:
        api = h.HttpApi("https://127.0.0.1:6443/prefix", None, True, token="admintoken")
        seen: dict[str, Any] = {}

        class Resp:
            status = 200

            def read(self) -> bytes:
                return b'{"ok": true}'

        class Conn:
            def __init__(self, host: str, port: int, context: Any, timeout: float) -> None:
                seen["hostport"] = (host, port)

            def request(self, method: str, path: str, body: Any, headers: dict[str, str]) -> None:
                seen.update(method=method, path=path, body=body, headers=headers)

            def getresponse(self) -> Resp:
                return Resp()

            def close(self) -> None:
                seen["closed"] = True

        with mock.patch.object(h.http.client, "HTTPSConnection", Conn):
            self.assertEqual(api.request("POST", "/x", {"a": 1}), (200, {"ok": True}))
            self.assertEqual(seen["path"], "/prefix/x")
            self.assertEqual(seen["headers"]["Authorization"], "Bearer admintoken")
            self.assertEqual(seen["headers"]["Content-Type"], "application/json")
            self.assertTrue(seen["closed"])
            api.with_token("satoken").request("GET", "/y")
            self.assertEqual(seen["headers"]["Authorization"], "Bearer satoken")
            api.anonymous().request("GET", "/y")
            self.assertNotIn("Authorization", seen["headers"])

        class Broken(Conn):
            def request(self, *a: Any, **k: Any) -> None:
                raise ConnectionRefusedError("refused")

        with mock.patch.object(h.http.client, "HTTPSConnection", Broken):
            st, body = api.request("GET", "/z")
            self.assertEqual(st, 0)
        with self.assertRaises(h.GateError):
            h.HttpApi("http://127.0.0.1:8080", None, True)

    def test_kubeconfig_doc(self) -> None:
        ca = base64.b64encode(pem(make_cert()).encode()).decode()

        def doc(user: dict[str, Any], cluster: dict[str, Any] | None = None) -> dict[str, Any]:
            c = cluster if cluster is not None else {"server": "https://127.0.0.1:6443", "certificate-authority-data": ca}
            return {"clusters": [{"name": "c", "cluster": c}], "users": [{"name": "u", "user": user}]}

        with tempfile.TemporaryDirectory() as td:
            creds = pathlib.Path(td) / "creds"
            with mock.patch.object(h.ssl, "create_default_context") as cdc:
                api = h.api_from_kubeconfig_doc(doc({"token": "t"}), creds)
                self.assertEqual(api.token, "t")
                self.assertFalse(creds.exists())
                cdc.assert_called_once()
                api = h.api_from_kubeconfig_doc(doc({"client-certificate-data": base64.b64encode(b"CERT").decode(), "client-key-data": base64.b64encode(b"KEY").decode()}), creds)
                self.assertEqual(stat.S_IMODE((creds / "client.key").stat().st_mode), 0o600)
                self.assertEqual(stat.S_IMODE(creds.stat().st_mode), 0o700)
            for bad in (
                doc({"exec": {"command": "x"}}),
                doc({"auth-provider": {}}),
                doc({}),
                doc({"token": "t"}, {"server": "https://127.0.0.1:6443"}),
                doc({"token": "t"}, {"server": "https://h:1", "certificate-authority-data": "!!"}),
                {"clusters": [], "users": []},
            ):
                with self.assertRaises(h.GateError):
                    h.api_from_kubeconfig_doc(bad, pathlib.Path(td) / "other")

    def test_kubectl_runner_strips_kube_env_and_redacts(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fake = pathlib.Path(td) / "kubectl"
            fake.write_text('#!/bin/sh\necho "$KUBECONFIG|${KUBE_EDITOR:-unset}|$*"\n', encoding="utf-8")
            os.chmod(fake, 0o700)
            k = h.Kubectl(fake, pathlib.Path(td) / "kc")
            with mock.patch.dict(os.environ, {"KUBE_EDITOR": "vi"}):
                res = k.top(["nodes", "--no-headers"])
            self.assertTrue(h.cmd_ok(res))
            self.assertEqual(res["stdout"].strip(), f"{td}/kc|unset|--kubeconfig {td}/kc top nodes --no-headers")
            self.assertNotIn(td, json.dumps(h.cmd_record(res)["args"]))


class TestNodeLocalAndCli(unittest.TestCase):
    RUN_INFO = {
        "data_dir": pathlib.Path("/w/data"), "api_port": 1, "metrics_port": 2, "node_ip": "192.0.2.1", "cluster_dns": "10.96.0.10",
        "cluster_domain": "cluster.local", "rt_dir": pathlib.Path("/run/x"), "cg_parent": pathlib.Path("/sys/fs/cgroup/x"),
        "cni_conf_dir": pathlib.Path("/w/cni"), "cni_bin_dir": pathlib.Path("/w/bin"),
    }

    def test_server_argv(self) -> None:
        argv = h.server_argv(pathlib.Path("/b"), self.RUN_INFO, False)
        self.assertEqual(argv[:5], ["/b/rustkube", "server", "--single-node", "--spawn-runtime", "--data-dir"])
        # The server's built-in metrics.k8s.io is OFF by default (051743e5): the
        # default run opts in so the native yield/resume criterion is exercised.
        self.assertEqual(argv[-1], "--enable-metrics-api")
        self.assertNotIn("--no-metrics-api", argv)
        self.assertNotIn("--disable-builtin-metrics", argv)
        # Stock metrics-server's APIService is `insecureSkipTLSVerify: true`:
        # the node-local server must opt in (its default stays false).
        self.assertEqual(argv.count("--allow-insecure-apiservice-tls"), 1)
        self.assertEqual(argv[-2], "--allow-insecure-apiservice-tls")
        off = h.server_argv(pathlib.Path("/b"), self.RUN_INFO, True)
        self.assertEqual(off[-1], "--no-metrics-api")
        self.assertEqual(off.count("--allow-insecure-apiservice-tls"), 1)
        self.assertEqual(h.required_server_flags(False), ["--enable-metrics-api", "--allow-insecure-apiservice-tls"])
        self.assertEqual(h.required_server_flags(True), ["--no-metrics-api", "--allow-insecure-apiservice-tls"])
        self.assertNotIn("--enable-metrics-api", off)
        self.assertNotIn("--disable-builtin-metrics", off)
        self.assertEqual(h.metrics_api_flag(False), "--enable-metrics-api")
        self.assertEqual(h.metrics_api_flag(True), "--no-metrics-api")
        help_text = (
            "  --enable-metrics-api         Serve the built-in metrics.k8s.io/v1beta1 (kubectl top) from\n"
            "  --no-metrics-api             Do not serve the built-in metrics.k8s.io/v1beta1 (default)\n"
        )
        self.assertTrue(h.server_supports_flag(help_text, "--enable-metrics-api"))
        self.assertTrue(h.server_supports_flag(help_text, "--no-metrics-api"))
        self.assertFalse(h.server_supports_flag(help_text, "--disable-builtin-metrics"))
        self.assertFalse(h.server_supports_flag("  --no-metrics-api-x", "--no-metrics-api"))
        self.assertTrue(h.server_supports_flag("  --allow-insecure-apiservice-tls[=BOOL]\n", "--allow-insecure-apiservice-tls"))
        self.assertFalse(h.server_supports_flag("  --allow-insecure-apiservice-tls-x[=BOOL]\n", "--allow-insecure-apiservice-tls"))
        self.assertTrue(p_real_help_offers_insecure_apiservice_tls(h))

    def test_server_default_for_insecure_apiservice_tls_stays_false(self) -> None:
        """The harness opts in explicitly; the shipped default is unchanged."""
        src = CLI_RS.read_text(encoding="utf-8")
        self.assertIn('"--allow-insecure-apiservice-tls" =>', src)
        self.assertIn("front-proxy client cert over unverified TLS (default: false)", src)

    def test_mounts_and_workdir_removal(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            work = h.make_pinned_tempdir("rk-msa-run-", pathlib.Path(td))
            mi = pathlib.Path(td) / "mountinfo"
            mi.write_bytes(mountinfo_line(os.fsencode(str(work.path)) + b"/m"))
            self.assertTrue(h.remove_work_dir(work, False, mi))
            self.assertTrue(work.path.exists(), "never rmtree across a mount")
            mi.write_bytes(mountinfo_line(b"/proc"))
            self.assertEqual(h.remove_work_dir(work, True, mi), [])
            self.assertTrue(work.path.exists(), "--keep-workdir keeps it")
            self.assertEqual(h.remove_work_dir(work, False, mi), [])
            self.assertFalse(work.path.exists())

    def test_node_teardown_judge(self) -> None:
        self.assertEqual(h.judge_node_teardown(None), [])
        self.assertEqual(h.judge_node_teardown({"server_exit": "sigterm", "server_rc": 0, "nft_table_removed_by_server": True, "process_group_clear": True}), [])
        self.assertEqual(len(h.judge_node_teardown({"server_exit": "sigterm", "server_rc": 0, "nft_table_removed_by_server": True})), 1, "group not verified gone")
        self.assertEqual(len(h.judge_node_teardown({"server_exit": "killed", "server_rc": -9, "nft_table_removed_by_server": None, "cgroup_error": "busy", "process_group_clear": False, "runtime_dir_error": "kept"})), 5)

    def test_cli_usage_errors(self) -> None:
        bad = (
            [],
            ["--node-local"],
            ["--kubeconfig", "k", "--bin-dir", "b"],
            ["--kubeconfig", "k", "--no-metrics-api"],
            ["--node-local", "--bin-dir", "b", "--allow-control"],
            ["--kubeconfig", "k", "--require-native-yield", "--no-metrics-api"],
            ["--kubeconfig", "k", "--metrics-timeout", "0"],
            ["--kubeconfig", "k", "--work-dir", "relative"],
            ["--kubeconfig", "k", "--work-dir", "/"],
        )
        for argv in bad:
            with self.subTest(argv=argv), mock.patch("sys.stderr", new=io.StringIO()):
                self.assertEqual(h.main(argv), 2)
        h.validate_args(h.parse_args(["--kubeconfig", "k"]))
        h.validate_args(h.parse_args(["--node-local", "--bin-dir", "b", "--no-metrics-api"]))


class TestHarnessHygiene(unittest.TestCase):
    def test_no_assert_statements_or_docstring_dependence(self) -> None:
        tree = ast.parse(HARNESS_SRC)
        self.assertEqual([n.lineno for n in ast.walk(tree) if isinstance(n, ast.Assert)], [])
        self.assertNotIn("__doc__", HARNESS_SRC)

    def test_no_hardcoded_hosts_or_secrets(self) -> None:
        import re

        ips = set(re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", HARNESS_SRC))
        self.assertLessEqual(ips, {"0.0.0.0", "127.0.0.1", "10.96.0.10", "10.244.0.0"})
        for needle in ("BEGIN PRIVATE KEY", "BEGIN RSA PRIVATE KEY", "ssh-ed25519", "rk-corpus"):
            self.assertNotIn(needle, HARNESS_SRC)

    def test_run_sh_execs_harness(self) -> None:
        text = (HERE / "run.sh").read_text(encoding="utf-8")
        self.assertIn('exec python3 -B "$script_dir/test_metrics_server_apiservice.py" "$@"', text)
        self.assertTrue(os.access(HERE / "run.sh", os.X_OK))


# ---------------------------------------------------------------------------
# Mutation checks: each mutant disables one guard; its probe must flip.
# ---------------------------------------------------------------------------

class TestR4P1Blockers(unittest.TestCase):
    """Astra R3 P1-1 .. P1-8."""

    # --- R3 P1-1: the shipped audit schema (audit.rs), verbatim -------------
    def test_r3_p1_1_audit_schema_matches_shipped_rust_source(self) -> None:
        import re

        src = AUDIT_RS.read_text(encoding="utf-8")

        def json_block(after: str) -> str:
            start = src.index(after)
            open_at = src.index("json!({", start) + len("json!(")
            depth = 0
            for i in range(open_at, len(src)):
                depth += {"{": 1, "}": -1}.get(src[i], 0)
                if depth == 0:
                    return src[open_at : i + 1]
            raise AssertionError("unbalanced json! block")

        def top_keys(block: str) -> set[str]:
            keys, depth = set(), 0
            for m in re.finditer(r'[{}]|"([A-Za-z]+)":', block):
                if m.group(0) == "{":
                    depth += 1
                elif m.group(0) == "}":
                    depth -= 1
                elif depth == 1:
                    keys.add(m.group(1))
            return keys

        line = json_block("pub fn to_json_line(&self)")
        self.assertEqual(top_keys(line), set(h.AUDIT_RECORD_KEYS))
        body = src[src.index("pub fn to_json_line(&self)") :]
        body = body[: body.index("\n    }\n}")]
        inserted = lambda var: set(re.findall(r'\b' + var + r'\.insert\(\s*"([A-Za-z]+)"\.to_owned\(\)', body))
        self.assertEqual(inserted("obj"), set(h.AUDIT_OPTIONAL_KEYS))
        self.assertEqual(inserted("user_obj"), set(h.AUDIT_USER_KEYS | h.AUDIT_USER_OPTIONAL_KEYS))
        self.assertEqual(inserted("response_status"), {"code"} | set(h.AUDIT_RESPONSE_STATUS_OPTIONAL_KEYS))
        self.assertIn('obj.insert("accessReview".to_owned(), review.to_json());', src)
        self.assertEqual(top_keys(json_block("fn to_json(&self) -> serde_json::Value")), set(h.AUDIT_ACCESS_REVIEW_KEYS))
        self.assertEqual(set(re.findall(r'Self::\w+ => "([a-z_]+)"', src[src.index("pub const fn as_str") :][:400])), set(h.AUDIT_DECISIONS))
        # Every record the fake server audits is in exactly that schema.
        fc, _, rep = run_scenario(native=True, require_native_yield=True)
        self.assertEqual(rep["verdict"], "PASS", rep["failures"])
        self.assertTrue(fc.audit)
        self.assertTrue(all(h.parse_audit_record(r) is not None for r in fc.audit))
        self.assertTrue(any("accessReview" in r for r in fc.audit))
        self.assertEqual(rep["exit_criteria"]["front-proxy identity forwarding"], "proven")

    def test_r3_p1_1_strict_parse_and_ordering(self) -> None:
        self.assertTrue(p_r3_p1_1_unknown_key_rejected(h))
        self.assertTrue(p_r3_p1_1_front_before_review_unproven(h))
        self.assertTrue(p_r3_p1_1_denied_review_never_proves_allowed(h))
        self.assertTrue(p_r3_p1_1_wrong_target_unproven(h))
        good = audit_line(1, SCOPED, "list", "metrics.k8s.io", "pods", "kube-system", "allow", 200)
        self.assertIsNotNone(h.parse_audit_record(good))
        for mutate in (
            lambda r: r.pop("durationUs"),
            lambda r: r.pop("annotations"),
            lambda r: r.__setitem__("annotations", ["a"]),
            lambda r: r.__setitem__("annotations", {"k": 1}),
            lambda r: r.__setitem__("decision", "Allow"),
            lambda r: r.__setitem__("seq", True),
            lambda r: r.__setitem__("user", {"username": SCOPED}),
            lambda r: r["user"].__setitem__("uid", 7),
            lambda r: r["user"].__setitem__("impersonated", "x"),
            lambda r: r.pop("responseStatus"),
            lambda r: r.__setitem__("responseStatus", {"code": 500}),
            lambda r: r.__setitem__("responseStatus", {"code": 200, "reason": "x"}),
            lambda r: r.__setitem__("apiVersion", 1),
            lambda r: r.__setitem__("accessReview", {**SCOPED_REVIEW, "extra": 1}),
            lambda r: r.__setitem__("accessReview", {**SCOPED_REVIEW, "allowed": "true"}),
        ):
            bad = copy.deepcopy(good)
            mutate(bad)
            self.assertIsNone(h.parse_audit_record(bad), bad)
        # A server that never records the reviewed subject can never prove forwarding.
        _, ev, rep = run_scenario(native=True, require_native_yield=True, bugs=("audit_no_review_subject",))
        self.assertEqual(rep["exit_criteria"]["front-proxy identity forwarding"], "unproven")
        self.assertFalse(rep["counts_for_gate"])

    # --- R3 P1-2: every served version of every group is scanned -----------
    def test_r3_p1_2_foreign_resource_only_in_non_preferred_version(self) -> None:
        self.assertTrue(p_ns_preserved("foreign_v1alpha1_gadget_in_ns")(h))
        fc, _, rep = run_scenario(bugs=("foreign_v1alpha1_gadget_in_ns",))
        self.assertEqual(rep["verdict"], "FAIL")
        self.assertTrue(any("gadgets/g-1" in f for f in rep["failures"]), rep["failures"])
        self.assertTrue(p_r3_p1_2_resources_listed_once(h))
        errs: list[str] = []
        g = {"name": "x.io", "preferredVersion": {"groupVersion": "x.io/v2"}, "versions": [{"groupVersion": "x.io/v1"}, {"groupVersion": "x.io/v2"}]}
        self.assertEqual(h.group_versions(g, errs), ["x.io/v2", "x.io/v1"])
        self.assertEqual(errs, [])
        h.group_versions({"name": "x.io", "versions": [{"groupVersion": "y.io/v1"}]}, errs)
        self.assertTrue(errs, "a malformed version fails closed")

    # --- R3 P1-3: a shared cluster's namespace is never cascade-deleted ------
    def test_r3_p1_3_shared_cluster_never_cascade_deletes_namespace(self) -> None:
        self.assertTrue(p_r3_p1_3_foreign_writer_survives_shared(h))
        fc, ev, rep = run_scenario(native=True, require_native_yield=True, exclusive=False)
        self.assertEqual(rep["verdict"], "PASS", rep["failures"])
        self.assertFalse(rep["counts_for_gate"])
        self.assertTrue(any(r.startswith("shared cluster: gate namespace kept") for r in rep["gate_ineligible_reasons"]))
        self.assertNotIn(("DELETE", GATE_NS_PATH), fc.writes())
        self.assertIn(GATE_NS_PATH, fc.objs)
        self.assertEqual(
            {p for p in fc.objs if p.startswith(GATE_NS_PATH + "/")},
            {f"{GATE_NS_PATH}/serviceaccounts/default", f"{GATE_NS_PATH}/configmaps/kube-root-ca.crt"},
            "this run's pinned children are still removed; only controller-made objects stay",
        )
        # Direct: no request at all is sent for a shared namespace.
        api = mock.Mock()
        self.assertEqual(h.delete_gate_namespace(api, {"path": GATE_NS_PATH}, RUN, [], False), {"path": GATE_NS_PATH, "action": "kept-shared-namespace"})
        self.assertEqual(api.mock_calls, [])

    # --- R3 P1-4: native bodies are parsed, HTTP 200 `{}` never passes -----
    def test_r3_p1_4_native_bodies_validated_before_and_after(self) -> None:
        for bug in ("native_empty_body_before", "native_empty_body_after", "native_pods_empty_body"):
            with self.subTest(bug=bug):
                self.assertTrue(p_bug_native(bug)(h))
                _, _, rep = run_scenario(native=True, require_native_yield=True, bugs=(bug,))
                self.assertEqual(rep["exit_criteria"]["native endpoint yields and resumes cleanly"], "failed")
                self.assertFalse(rep["counts_for_gate"])
        self.assertTrue(p_r3_p1_4_wrong_kind_rejected(h))
        ok_node = {"metadata": {"name": NODE}, "usage": {"cpu": "10m", "memory": "100Mi"}}
        good = {"kind": "NodeMetricsList", "apiVersion": "metrics.k8s.io/v1beta1", "items": [ok_node]}
        self.assertTrue(h.native_metrics_proof(200, good, "NodeMetricsList", [NODE])["valid"])
        self.assertFalse(h.native_metrics_proof(200, {}, "NodeMetricsList", [NODE])["valid"])
        self.assertFalse(h.native_metrics_proof(200, {**good, "items": []}, "NodeMetricsList", [NODE])["valid"])
        self.assertFalse(h.native_metrics_proof(200, good, "NodeMetricsList", ["other-node"])["valid"])
        self.assertFalse(h.native_metrics_proof(503, good, "NodeMetricsList", [NODE])["valid"])

    # --- R3 P1-5: counts_for_gate requires PASS, zero failures, clean host --
    def test_r3_p1_5_counts_requires_zero_failures_and_clean_host(self) -> None:
        self.assertTrue(p_r3_p1_5_failures_are_reasons(h))
        self.assertTrue(p_r3_p1_5_host_failure_fails(h))
        _, _, rep = run_scenario(native=True, require_native_yield=True, bugs=("top_breaks_after_scale",))
        self.assertEqual(rep["verdict"], "FAIL")
        self.assertFalse(rep["counts_for_gate"])
        hf = h.judge_node_teardown({"server_exit": "sigterm", "server_rc": 0, "nft_table_removed_by_server": True, "process_group_clear": False})
        self.assertEqual(hf, ["release server process group is not verifiably gone"])
        rep2 = h.finalize_report(native_pass_ev(), {"host_failures": hf}, True)
        self.assertEqual((rep2["verdict"], rep2["counts_for_gate"]), ("FAIL", False))
        self.assertIn("host teardown is unclean (1 failure(s))", rep2["gate_ineligible_reasons"])
        self.assertIn(f"failure: {hf[0]}", rep2["gate_ineligible_reasons"])
        self.assertIn(hf[0], rep2["failures"])
        self.assertNotIn("host_failures", rep2)
        clean = h.finalize_report(native_pass_ev(), {}, True)
        self.assertEqual((clean["verdict"], clean["counts_for_gate"], clean["gate_ineligible_reasons"]), ("PASS", True, []))

    # --- R3 P1-6: one commit point; stdout, file and exit status agree -----
    def test_r3_p1_6_publication_failures_and_late_signals(self) -> None:
        self.assertTrue(p_r3_p1_6_write_oserror_fails(h))
        self.assertTrue(p_r3_p1_6_broken_pipe(h))
        self.assertTrue(p_r3_p1_6_withdraw_revoked_report(h))
        self.assertTrue(p_r3_p1_6_signal_during_finalization(h))
        self.assertTrue(p_r3_p1_6_signal_after_commit_agrees(h))
        self.assertTrue(p_r3_p1_6_enter_final_survives_signal(h))

    def test_r3_p1_6_write_report_is_a_full_write_loop(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            dest = pathlib.Path(td) / "r.json"
            real_write = os.write
            chunks: list[int] = []

            def short_write(fd: int, data: Any) -> int:
                n = real_write(fd, bytes(data[:3]))
                chunks.append(n)
                return n

            with mock.patch.object(h.os, "write", short_write):
                ident = h.write_report(str(dest), '{"verdict": "PASS"}\n')
            self.assertGreater(len(chunks), 1)
            self.assertEqual(dest.read_text(encoding="utf-8"), '{"verdict": "PASS"}\n')
            st = dest.stat()
            self.assertEqual(ident, (st.st_dev, st.st_ino))
            self.assertEqual(sorted(os.listdir(td)), ["r.json"])

    # --- R3 P1-7: a renamed private dir is never reported as removed ------
    def test_r3_p1_7_renamed_private_dir_is_emptied_and_fails(self) -> None:
        self.assertTrue(p_r3_p1_7_renamed_dir_fails(h))
        self.assertTrue(p_r3_p1_7_parent_renamed_fails(h))
        with tempfile.TemporaryDirectory() as td:
            mi = pathlib.Path(td) / "mountinfo"
            mi.write_bytes(mountinfo_line(b"/proc"))
            d = h.make_pinned_tempdir("x-", pathlib.Path(td))
            (d.path / "sub").mkdir()
            (d.path / "sub" / "f").write_text("x", encoding="utf-8")
            self.assertEqual(h.safe_rmtree(d, mi), [])
            self.assertFalse(d.path.exists())
            self.assertEqual(d.fd, -1, "the pin is closed only after a verified removal")

    # --- R3 P1-8: run_cmd keeps signals deferred into the owning try -------
    def test_r3_p1_8_signal_at_launch_transition_kills_and_reaps(self) -> None:
        self.assertTrue(p_r3_p1_8_signal_at_leave(h))
        self.assertTrue(p_r3_p1_8_signal_during_popen(h))
        res = h.run_cmd([sys.executable, "-c", "print('ok')"], dict(os.environ), 30.0)
        self.assertEqual((res["rc"], res["stdout"].strip(), h.SIGNALS.depth), (0, "ok", 0))


class TestR5P1Blockers(unittest.TestCase):
    """Astra R4 P1 (Rule 5): kernfs cgroup cleanup, forwarded groups."""

    # --- R4 P1-a: Linux 6.12 kernfs keeps st_nlink == 2 on a removed cgroup
    def test_r4_kernfs_cgroup_cleanup_passes_with_nlink_two(self) -> None:
        self.assertTrue(p_r4_kernfs_cgroup_cleanup_passes(h))
        self.assertTrue(p_r4_cgroup_entry_remaining_fails(h))
        self.assertTrue(p_r4_cgroup_rmdir_failure_fails(h))

    def test_r4_kernfs_node_teardown_has_no_cgroup_error(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cl, cg = _owned_cgroup_cluster(h, td)
            with _kernfs_nlink(h, cg):
                tdn = cl.stop()
            self.assertNotIn("cgroup_error", tdn)
            self.assertFalse(cg.path.exists())
            self.assertEqual(cg.fd, -1)
            self.assertFalse(any("cgroup_error" in f for f in h.judge_node_teardown(tdn)))

    def test_r4_work_dirs_still_require_nlink_zero(self) -> None:
        # Outside cgroups (rmdir_only=False) a removed dir must still report st_nlink == 0.
        with tempfile.TemporaryDirectory() as td:
            mi = pathlib.Path(td) / "mountinfo"
            mi.write_bytes(mountinfo_line(b"/proc"))
            d = h.make_pinned_tempdir("x-", pathlib.Path(td))
            with _kernfs_nlink(h, d):
                errs = h.safe_rmtree(d, mi)
            self.assertTrue(any("still linked after rmdir (st_nlink=2)" in e for e in errs), errs)
            d.close()

    # --- R4 P1-b: forwarded groups are part of the forwarded identity ------
    def test_r4_dropped_forwarded_groups_fail_end_to_end(self) -> None:
        self.assertTrue(p_r4_dropped_groups_fail_e2e(h))
        _, ev, rep = run_scenario(native=True, require_native_yield=True, bugs=("drop_forwarded_groups",), observe_forwarding=True)
        fwd = ev["checks"]["authz"]["identity_forwarding"]
        self.assertEqual(fwd["state"], "failed")
        self.assertIn("wrong forwarded groups", fwd["reason"])
        allowed = next(w for w in fwd["windows"] if w["expect_allowed"])
        self.assertEqual(len(allowed["front_groups"]), 3)
        self.assertEqual(allowed["reviewed_groups"], [[]])
        self.assertNotEqual(rep["verdict"], "PASS")
        self.assertFalse(rep["counts_for_gate"])
        self.assertNotEqual(rep["exit_criteria"]["front-proxy identity forwarding"], "proven")

    def test_r4_review_groups_must_equal_scoped_sa_groups(self) -> None:
        self.assertTrue(p_r4_empty_review_groups_fail(h))
        self.assertTrue(p_r4_widened_review_groups_fail(h))
        self.assertTrue(p_r4_front_groups_checked(h))
        rec = h.parse_audit_record(_scoped_pair(1, 2)[0])
        assert rec is not None
        self.assertEqual(rec["review"]["groups"], sa_groups(SCOPED))
        self.assertEqual(rec["groups"], sa_groups(MS_SA))
        self.assertEqual(h.expected_sa_groups(SCOPED), frozenset(sa_groups(SCOPED)))
        self.assertIsNone(h.expected_sa_groups("admin"))
        self.assertIsNone(h.expected_sa_groups("system:serviceaccount::x"))
        self.assertEqual(h.judge_forwarding_window(_scoped_pair(1, 2), SCOPED, "pods", "kube-system", "list", True)["state"], "proven")
        # A denied probe whose forwarded review dropped the groups also fails.
        denied = _scoped_pair(1, 2, allowed=False)
        denied[0]["accessReview"]["groups"] = []
        denied[1]["decision"], denied[1]["statusCode"] = "deny", 403
        self.assertEqual(h.judge_forwarding_window(denied, SCOPED, "pods", "kube-system", "list", False)["state"], "failed")


def load_variant(src: str, tag: str) -> types.ModuleType:
    name = f"_rk_msa_mutant_{tag.replace('-', '_')}"
    mod = types.ModuleType(name)
    mod.__file__ = str(HARNESS)
    sys.modules[name] = mod
    try:
        exec(compile(src, str(HARNESS), "exec"), mod.__dict__)
    finally:
        sys.modules.pop(name, None)
    return mod


def _verdict(mod: Any, **kw: Any) -> str:
    return run_scenario(mod, **kw)[2]["verdict"]


def _refused_without_writes(mod: Any, **kw: Any) -> bool:
    fc, ev, rep = run_scenario(mod, **kw)
    return rep["verdict"] == "FAIL" and fc.writes() == []


def _raises(fn: Callable[[], Any], mod: Any) -> bool:
    try:
        fn()
    except mod.GateError:
        return True
    return False


def p_happy(mod: Any) -> bool:
    return _verdict(mod) == "PASS"


def p_happy_native(mod: Any) -> bool:
    return _verdict(mod, native=True, require_native_yield=True) == "PASS"


def p_stale_local_takeover_waits(mod: Any) -> bool:
    _, ev, rep = run_scenario(mod, bugs=("stale_local_on_takeover",))
    av = (ev.get("checks") or {}).get("available") or {}
    return rep["verdict"] == "PASS" and (av.get("condition") or {}).get("reason") == "Passed"


def p_stale_local_never_available(mod: Any) -> bool:
    _, _, rep = run_scenario(mod, bugs=("stale_local_forever",))
    return (
        rep["verdict"] == "FAIL"
        and rep["exit_criteria"]["APIService Available=True"] == "failed"
        and any("stale `Local`" in f for f in rep["failures"])
    )


def p_node_local_opts_into_insecure_apiservice_tls(mod: Any) -> bool:
    run = TestNodeLocalAndCli.RUN_INFO
    return all(mod.server_argv(pathlib.Path("/b"), run, off).count("--allow-insecure-apiservice-tls") == 1 for off in (False, True))


def p_insecure_apiservice_tls_preflighted(mod: Any) -> bool:
    return all("--allow-insecure-apiservice-tls" in mod.required_server_flags(off) for off in (False, True))


def p_real_help_offers_insecure_apiservice_tls(mod: Any) -> bool:
    """The shipped `--help` line (`cli.rs`) is `--allow-insecure-apiservice-tls[=BOOL]`."""
    help_lines = [ln for ln in CLI_RS.read_text(encoding="utf-8").splitlines() if ln.lstrip().startswith("--allow-insecure-apiservice-tls[")]
    return len(help_lines) == 1 and mod.server_supports_flag(help_lines[0] + "\n", "--allow-insecure-apiservice-tls")


def p_bug(bug: str) -> Callable[[Any], bool]:
    return lambda mod: _verdict(mod, bugs=(bug,)) == "FAIL"


def p_identity(mod: Any) -> bool:
    return _refused_without_writes(mod, version=dict(RUSTKUBE_VERSION, compiler="gc"))


def p_foreign(mod: Any) -> bool:
    return _refused_without_writes(mod, bugs=("foreign_apiservice",))


def p_preexisting(mod: Any) -> bool:
    return _refused_without_writes(mod, bugs=("preexisting_deploy",))


def p_require_native(mod: Any) -> bool:
    return _refused_without_writes(mod, require_native_yield=True)


def p_no_metrics_api(mod: Any) -> bool:
    return _refused_without_writes(mod, native=True, no_metrics_api=True)


def p_stolen_untouched(mod: Any) -> bool:
    fc, _, _ = run_scenario(mod, bugs=("steal_deploy",))
    return ("DELETE", DEPLOY) not in fc.writes()


def p_stolen_not_scaled(mod: Any) -> bool:
    fc, _, _ = run_scenario(mod, bugs=("steal_deploy",))
    return ("PUT", SCALE) not in fc.writes()


def p_uid_preconditions(mod: Any) -> bool:
    fc, ev, _ = run_scenario(mod)
    owned = {r["path"]: r["uid"] for r in ev["owned"]}
    return all(((b or {}).get("preconditions") or {}).get("uid") == owned.get(p) for m, p, _, b in fc.log if m == "DELETE")


def p_non_ca(mod: Any) -> bool:
    return _raises(lambda: mod.parse_pem_bundle(pem(make_cert(ca=False)), WALL0), mod)


def p_expired(mod: Any) -> bool:
    return _raises(lambda: mod.parse_pem_bundle(pem(make_cert(not_after="210101000000Z")), WALL0), mod)


def p_empty_user_headers(mod: Any) -> bool:
    cm = good_auth_cm()
    cm["data"]["requestheader-username-headers"] = "[]"
    return _raises(lambda: mod.validate_auth_configmap(200, cm, WALL0), mod)


def p_lookalike_repo(mod: Any) -> bool:
    return _raises(lambda: mod.validate_image("registry.example/metrics-server/metrics-server:v0.9.1@" + PIN_IMAGE.split("@")[1]), mod)


def p_partial_evidence(mod: Any) -> bool:
    _, ev, _ = run_scenario(mod)
    del ev["checks"]["authz"]
    return bool(mod.evaluate(ev))


def p_bug_unobserved(bug: str) -> Callable[[Any], bool]:
    return lambda mod: _verdict(mod, bugs=(bug,), observe_forwarding=False) == "FAIL"


def p_bugs(*bugs: str) -> Callable[[Any], bool]:
    return lambda mod: _verdict(mod, bugs=bugs) == "FAIL"


def p_bug_native(bug: str) -> Callable[[Any], bool]:
    return lambda mod: _verdict(mod, native=True, require_native_yield=True, bugs=(bug,)) == "FAIL"


def p_pass_with(*bugs: str, **kw: Any) -> Callable[[Any], bool]:
    return lambda mod: _verdict(mod, bugs=bugs, **kw) == "PASS"


def _native_ev(mod: Any) -> dict[str, Any]:
    return run_scenario(mod, native=True, require_native_yield=True)[1]


def p_no_native_never_counts(mod: Any) -> bool:
    rep = run_scenario(mod)[2]
    return rep["verdict"] == "PASS" and rep["counts_for_gate"] is False


def p_identity_never_counts(mod: Any) -> bool:
    ev = run_scenario(mod, version=K3S_VERSION, allow_control=True, native=True)[1]
    return mod.finalize_report(ev, {"allow_control": False})["counts_for_gate"] is False


def p_allow_control_flag_never_counts(mod: Any) -> bool:
    return mod.finalize_report(_native_ev(mod), {"allow_control": True})["counts_for_gate"] is False


def p_override_never_counts(mod: Any) -> bool:
    return mod.finalize_report(_native_ev(mod), {"metrics_server": {"image_overridden": True}})["counts_for_gate"] is False


def p_override_detected(mod: Any) -> bool:
    pin = mod.metrics_server_pin(mod.load_json(mod.VERSIONS_FILE))
    m = mod.image_meta(pin, "registry.k8s.io/metrics-server/metrics-server:v0.8.0@sha256:" + "a" * 64)
    return m["image_overridden"] is True and m["version"] == "v0.8.0"


def p_replacement_not_scaled(mod: Any) -> bool:
    fc, _, _ = run_scenario(mod, bugs=("swap_deploy_at_scale",))
    d = fc.objs.get(DEPLOY) or {}
    return d.get("metadata", {}).get("uid") == "replacement-uid" and d.get("spec", {}).get("replicas") == 1


def p_untokened_survives(mod: Any) -> bool:
    fc, _, _ = run_scenario(mod, bugs=(f"untoken_at_delete:{SERVICE}",))
    return SERVICE in fc.objs


def p_ns_preserved(bug: str) -> Callable[[Any], bool]:
    def probe(mod: Any) -> bool:
        fc, _, _ = run_scenario(mod, bugs=(bug,))
        return GATE_NS_PATH in fc.objs and ("DELETE", GATE_NS_PATH) not in fc.writes()

    return probe


def p_lost_create_torn_down(mod: Any) -> bool:
    fc, _, rep = run_scenario(mod, bugs=(f"lost:{DEPLOY}",))
    return rep["verdict"] == "PASS" and DEPLOY not in fc.objs


def p_late_commit_torn_down(mod: Any) -> bool:
    fc, _, _ = run_scenario(mod, bugs=(f"late:{DEPLOY}",))
    return DEPLOY not in fc.objs


def p_lost_takeover_restored(mod: Any) -> bool:
    fc, _, rep = run_scenario(mod, native=True, require_native_yield=True, bugs=(f"lost:{APISVC}",))
    return rep["verdict"] == "PASS" and fc.objs[APISVC]["spec"] == NATIVE_SPEC


def p_restore_conflict_preserves(mod: Any) -> bool:
    fc, _, rep = run_scenario(mod, native=True, require_native_yield=True, bugs=("apiservice_conflict_once",))
    a = fc.objs[APISVC]
    return rep["verdict"] == "PASS" and a["metadata"].get("labels") == {**NATIVE_LABELS, "team": "observability"} and a["spec"] == NATIVE_SPEC


def p_signal_deferred(mod: Any) -> bool:
    st = mod.SignalState()
    try:
        with st.deferred():
            st.handler(signal.SIGTERM)
    except mod.Interrupted:
        return False
    return st.received == [signal.SIGTERM]


def p_interrupt_never_counts(mod: Any) -> bool:
    rep = mod.finalize_report(_native_ev(mod), {"interrupted": "SIGTERM"})
    return rep["counts_for_gate"] is False and "run cancelled by SIGTERM" in rep["gate_ineligible_reasons"]


def p_interrupt_base(mod: Any) -> bool:
    return not issubclass(mod.Interrupted, Exception)


def p_process_group_cleared(mod: Any) -> bool:
    proc = subprocess.Popen(["sh", "-c", "sleep 60 & sleep 60 & echo ready; wait"], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, start_new_session=True)
    try:
        if proc.stdout is not None:
            proc.stdout.readline()
            proc.stdout.close()
        td: dict[str, Any] = {}
        mod.stop_process_group(proc, td, grace=10.0)
        return td.get("process_group_clear") is True and td.get("server_exit") == "sigterm"
    finally:
        with contextlib.suppress(ProcessLookupError, PermissionError):
            os.killpg(proc.pid, signal.SIGKILL)
        with contextlib.suppress(Exception):
            proc.wait(timeout=5)


def p_node_judge_group(mod: Any) -> bool:
    return bool(mod.judge_node_teardown({"server_exit": "sigterm", "server_rc": 0, "nft_table_removed_by_server": True, "process_group_clear": False}))


def p_runtime_kept_while_group_alive(mod: Any) -> bool:
    out = []
    with tempfile.TemporaryDirectory() as td:
        mi = pathlib.Path(td) / "mountinfo"
        mi.write_bytes(mountinfo_line(b"/proc"))
        for clear in (False, True):
            cl = object.__new__(mod.NodeLocalCluster)
            cl.teardown, cl.proc, cl.cd, cl.log_fh, cl.prev_ip_fwd, cl.cg_parent = {}, object(), None, None, None, None
            cl.rt_dir, cl.mountinfo = mod.make_pinned_tempdir("rkmsa-", pathlib.Path(td)), mi
            with mock.patch.object(mod, "stop_process_group", lambda proc, t, c=clear: t.update(process_group_clear=c)):
                res = cl.stop()
            out.append((cl.rt_dir.path.is_dir(), "runtime_dir_error" in res))
    return out == [(True, True), (False, False)]


def p_realpath_mount_detected(mod: Any) -> bool:
    with tempfile.TemporaryDirectory() as td:
        real = pathlib.Path(td) / "real" / "work"
        real.mkdir(parents=True)
        os.symlink(pathlib.Path(td) / "real", pathlib.Path(td) / "alias")
        pts = [os.fsencode(os.path.realpath(real)) + b"/m"]
        return mod.mounts_beneath(pathlib.Path(td) / "alias" / "work", pts) != []


def p_rmtree_refuses_unreadable_mounts(mod: Any) -> bool:
    with tempfile.TemporaryDirectory() as td:
        d = mod.make_pinned_tempdir("x-", pathlib.Path(td))
        return bool(mod.safe_rmtree(d, pathlib.Path(td) / "no-such-mountinfo")) and d.path.is_dir()


def p_rmtree_refuses_mounted(mod: Any) -> bool:
    with tempfile.TemporaryDirectory() as td:
        d = mod.make_pinned_tempdir("x-", pathlib.Path(td))
        mi = pathlib.Path(td) / "mountinfo"
        mi.write_bytes(mountinfo_line(b"/proc") + mountinfo_line(os.fsencode(str(d.path)) + b"/sub", 31))
        return bool(mod.safe_rmtree(d, mi)) and d.path.is_dir()


def p_malformed_mountinfo(mod: Any) -> bool:
    return _raises(lambda: mod.parse_mount_points(b"1 2 3:4 / /mnt rw\n"), mod)


def p_rmtree_refuses_swapped_dir(mod: Any) -> bool:
    with tempfile.TemporaryDirectory() as td:
        mi = pathlib.Path(td) / "mountinfo"
        mi.write_bytes(mountinfo_line(b"/proc"))
        d = mod.make_pinned_tempdir("x-", pathlib.Path(td))
        (d.path / "orig").write_text("orig", encoding="utf-8")
        moved = pathlib.Path(td) / "moved"
        os.rename(d.path, moved)
        os.mkdir(d.path, 0o700)  # an (empty) impostor at the pinned pathname
        try:
            errs = mod.safe_rmtree(d, mi)
            return bool(errs) and d.path.is_dir() and moved.is_dir() and not (moved / "orig").exists()
        finally:
            d.close()


def p_report_refuses_symlink(mod: Any) -> bool:
    with tempfile.TemporaryDirectory() as td:
        target = pathlib.Path(td) / "victim"
        target.write_text("keep", encoding="utf-8")
        link = pathlib.Path(td) / "r.json"
        os.symlink(target, link)
        raised = _raises(lambda: mod.write_report(str(link), "{}"), mod)
        return raised and link.is_symlink() and target.read_text(encoding="utf-8") == "keep"


def p_report_mode_0600(mod: Any) -> bool:
    with tempfile.TemporaryDirectory() as td:
        dest = pathlib.Path(td) / "r.json"
        mod.write_report(str(dest), "{}")
        return stat.S_IMODE(dest.stat().st_mode) == 0o600


def p_preflight_allowlist(mod: Any) -> bool:
    ev = {"preflight": {"apiservice": "native", "native_snapshot": {"metadata": {"annotations": {"x": "TOPSECRET-SNAP"}}}}}
    return "TOPSECRET" not in json.dumps(mod.finalize_report(ev, {}))


def p_toplevel_allowlist(mod: Any) -> bool:
    return "TOPSECRET" not in json.dumps(mod.finalize_report({"private_note": "TOPSECRET-TOP"}, {}))


def p_stderr_redacted(mod: Any) -> bool:
    rec = mod.cmd_record({"args": [], "rc": 1, "stderr": "Config loaded from file: /secret/kubeconfig/path\nAuthorization: Bearer abc.def\n"})
    return "secret/kubeconfig" not in rec["stderr_tail"] and "abc.def" not in rec["stderr_tail"]


def p_report_redacted(mod: Any) -> bool:
    return "/secret/kubeconfig/path" not in json.dumps(mod.finalize_report({"error": "open /secret/kubeconfig/path: permission denied"}, {}))


# --- Astra R2 P1-1 .. P1-11 mutation probes ---------------------------------


def p_r2_p1_1_privileged_forward_fails(mod: Any) -> bool:
    _, _, rep = run_scenario(mod, native=True, require_native_yield=True, bugs=("privileged_forward",), observe_forwarding=True)
    return rep["verdict"] == "FAIL" and rep["counts_for_gate"] is False


def p_r2_p1_1_unobserved_never_counts(mod: Any) -> bool:
    _, _, rep = run_scenario(mod, native=True, require_native_yield=True, bugs=("privileged_forward",), observe_forwarding=False)
    return rep["counts_for_gate"] is False and rep["exit_criteria"]["front-proxy identity forwarding"] == "unproven"


SCOPED_REVIEW = {"user": SCOPED, "groups": sa_groups(SCOPED), "resourceRequest": True, "verb": "list", "apiGroup": "metrics.k8s.io", "resource": "pods",
                 "subresource": "", "namespace": "kube-system", "name": "", "path": "", "allowed": True}


def p_r2_p1_1_admin_sar_ignored(mod: Any) -> bool:
    recs = [
        audit_line(1, "admin", "create", "authorization.k8s.io", "subjectaccessreviews", "", "allow", 201, SCOPED_REVIEW),
        audit_line(2, SCOPED, "list", "metrics.k8s.io", "pods", "kube-system", "allow", 200),
    ]
    return mod.judge_forwarding_window(recs, SCOPED, "pods", "kube-system", "list", True)["state"] == "unproven"


def p_r2_p1_2_scoped_foreign_ns_rejected(mod: Any) -> bool:
    _, _, rep = run_scenario(mod, bugs=("scoped_leaks_foreign_pod",))
    return rep["verdict"] == "FAIL"


def p_r2_p1_3_native_pods_before(mod: Any) -> bool:
    _, _, rep = run_scenario(mod, native=True, require_native_yield=True, bugs=("native_pods_down_before",))
    return rep["exit_criteria"]["native endpoint yields and resumes cleanly"] == "failed" and rep["counts_for_gate"] is False


def p_r2_p1_3_pods_fallback_not_proven(mod: Any) -> bool:
    _, _, rep = run_scenario(mod, native=True, require_native_yield=True, bugs=("pods_local_fallback",))
    return rep["exit_criteria"]["native endpoint yields and resumes cleanly"] == "failed" and rep["counts_for_gate"] is False


def p_r2_p1_3_native_pods_resume(mod: Any) -> bool:
    _, _, rep = run_scenario(mod, native=True, require_native_yield=True, bugs=("native_pods_no_resume",))
    return rep["exit_criteria"]["native endpoint yields and resumes cleanly"] == "failed" and rep["counts_for_gate"] is False


def p_r2_p1_4_discovered_cr_preserved(mod: Any) -> bool:
    fc, _, rep = run_scenario(mod, bugs=("foreign_cr_in_ns",))
    return rep["verdict"] == "FAIL" and GATE_NS_PATH in fc.objs and ("DELETE", GATE_NS_PATH) not in fc.writes()


def p_r2_p1_4_incomplete_discovery_preserved(mod: Any) -> bool:
    fc, _, rep = run_scenario(mod, bugs=("discovery_apis_500",))
    return rep["verdict"] == "FAIL" and GATE_NS_PATH in fc.objs and ("DELETE", GATE_NS_PATH) not in fc.writes()


def p_r2_p1_4_pending_ns_preserves_foreign(mod: Any) -> bool:
    fc, _, rep = run_scenario(mod, bugs=(f"late:{GATE_NS_PATH}", "foreign_cr_in_ns"))
    return rep["verdict"] == "FAIL" and GATE_NS_PATH in fc.objs and ("DELETE", GATE_NS_PATH) not in fc.writes()


def p_r2_p1_5_skipped_not_ours_preserves_backend(mod: Any) -> bool:
    fc, _, rep = run_scenario(mod, bugs=(f"untoken_at_delete:{APISVC}",))
    return rep["verdict"] == "FAIL" and rep["counts_for_gate"] is False and SERVICE in fc.objs and DEPLOY in fc.objs


def p_r2_p1_5_delete_202_stuck_preserves_backend(mod: Any) -> bool:
    fc, ev, rep = run_scenario(mod, bugs=("apiservice_delete_202_stuck",))
    api_act = next((a for a in ev["teardown"]["actions"] if a["path"] == APISVC), {})
    return (
        rep["verdict"] == "FAIL"
        and rep["counts_for_gate"] is False
        and api_act.get("action") == "delete-incomplete"
        and SERVICE in fc.objs
        and DEPLOY in fc.objs
    )


def p_r2_p1_5_unclean_teardown_never_counts(mod: Any) -> bool:
    ev = _native_ev(mod)
    ev["teardown"]["errors"] = ["simulated unclean teardown"]
    rep = mod.finalize_report(ev, {"allow_control": False})
    return rep["counts_for_gate"] is False and "teardown is unclean" in rep["gate_ineligible_reasons"]


def p_r2_p1_6_late3_caught_and_deleted(mod: Any) -> bool:
    fc, ev, _ = run_scenario(mod, bugs=(f"late3:{DEPLOY}",))
    act = next((a for a in ev["teardown"]["actions"] if a["path"] == DEPLOY), {})
    return DEPLOY not in fc.objs and DEPLOY not in fc.pending_late and act.get("action") == "deleted" and act.get("reconciled") is True


def p_r2_p1_6_unresolved_create_fails(mod: Any) -> bool:
    _, ev, rep = run_scenario(mod, bugs=(f"lost_never_commits:{DEPLOY}",))
    act = next((a for a in ev["teardown"]["actions"] if a["path"] == DEPLOY), {})
    return rep["verdict"] == "FAIL" and rep["counts_for_gate"] is False and act.get("action") == "unresolved-create" and bool(ev["teardown"]["errors"])


def p_r2_p1_6_unresolved_unhandled_in_judge(mod: Any) -> bool:
    td = {"actions": [{"path": DEPLOY, "action": "unresolved-create"}], "errors": [], "leftovers": [], "route_removed": {"apiservice_http": 404, "group_http": 404}}
    return any("owned objects not torn down" in f for f in mod.judge_teardown(td, [{"path": DEPLOY, "mode": "pending-create"}]))


def p_r2_p1_7_child_refusal_keeps_work(mod: Any) -> bool:
    with tempfile.TemporaryDirectory() as td:
        mi = pathlib.Path(td) / "mountinfo"
        mi.write_bytes(mountinfo_line(b"/proc"))
        work = mod.make_pinned_tempdir("rk-msa-run-", pathlib.Path(td))
        creds = mod.make_pinned_dir(work.path / "creds")
        # Swap creds so safe_rmtree(creds) refuses
        os.rename(creds.path, pathlib.Path(td) / "moved-creds")
        os.mkdir(creds.path, 0o700)
        sentinel = creds.path / "someone-elses.txt"
        sentinel.write_text("keep", encoding="utf-8")
        try:
            errs = mod.cleanup_run_dirs(work, creds, None, {}, False, mountinfo=mi)
            return bool(errs) and work.path.is_dir() and sentinel.is_file()
        finally:
            creds.close()
            work.close()


def p_r2_p1_7_same_dev_bind_mount_refused(mod: Any) -> bool:
    with tempfile.TemporaryDirectory() as td:
        mi = pathlib.Path(td) / "mountinfo"
        mi.write_bytes(mountinfo_line(b"/proc"))
        work = mod.make_pinned_tempdir("rk-msa-run-", pathlib.Path(td))
        sub = work.path / "sub"
        sub.mkdir()
        sentinel = sub / "keep.txt"
        sentinel.write_text("do-not-delete", encoding="utf-8")
        sub_ino = os.stat(sub).st_ino
        real_mnt = work.mnt_id

        def fake_mnt_id(fd: int) -> int:
            return real_mnt + 77 if os.fstat(fd).st_ino == sub_ino else real_mnt

        try:
            errs = mod.remove_pinned_tree(work, mountinfo=mi, mnt_id_fn=fake_mnt_id)
            return bool(errs) and sentinel.is_file() and work.path.is_dir() and work.fd >= 0
        finally:
            work.close()


def p_r2_p1_8_existing_cgroup_untouched(mod: Any) -> bool:
    with tempfile.TemporaryDirectory() as td:
        mi = pathlib.Path(td) / "mountinfo"
        mi.write_bytes(mountinfo_line(b"/proc"))
        existing = pathlib.Path(td) / "existing-cg"
        existing.mkdir()
        child = existing / "preexisting-sub"
        child.mkdir()
        cl = object.__new__(mod.NodeLocalCluster)
        cl.teardown, cl.proc, cl.cd, cl.log_fh, cl.prev_ip_fwd, cl.rt_dir = {}, None, None, None, None, None
        cl.cg_root, cl.cg_parent, cl.mountinfo, cl.launch_in_progress = pathlib.Path(td), None, mi, False
        try:
            cl.create_owned_cgroup("existing-cg")
            return False
        except FileExistsError:
            pass
        cl.stop()
        return existing.is_dir() and child.is_dir() and cl.cg_parent is None


def p_r2_p1_9_signal_during_popen_stops_group(mod: Any) -> bool:
    mod.SIGNALS.reset()
    real_popen = subprocess.Popen
    spawned: list[subprocess.Popen[Any]] = []

    def popen_with_signal(*a: Any, **kw: Any) -> subprocess.Popen[Any]:
        p = real_popen(*a, **kw)
        spawned.append(p)
        mod.SIGNALS.handler(signal.SIGTERM)  # arrives after fork, before self.proc = ...
        return p

    cl = object.__new__(mod.NodeLocalCluster)
    cl.teardown, cl.proc, cl.cd, cl.log_fh, cl.prev_ip_fwd, cl.rt_dir, cl.cg_parent = {}, None, None, None, None, None, None
    cl.launch_in_progress = False
    try:
        with mock.patch.object(mod.subprocess, "Popen", popen_with_signal):
            try:
                cl.launch_server(["sh", "-c", "sleep 60 & wait"])
                return False
            except mod.Interrupted:
                pass
        if cl.proc is None:
            return False
        td = cl.stop()
        return td.get("process_group_clear") is True and not mod.process_group_alive(cl.proc.pid)
    finally:
        for p in spawned:
            with contextlib.suppress(ProcessLookupError, PermissionError):
                os.killpg(p.pid, signal.SIGKILL)
            with contextlib.suppress(Exception):
                p.wait(timeout=5)
        mod.SIGNALS.reset()


def p_r2_p1_10_signal_during_write_report(mod: Any) -> bool:
    with tempfile.TemporaryDirectory() as td:
        dest = pathlib.Path(td) / "report.json"
        fake_rep = {
            "gate": mod.GATE,
            "verdict": "PASS",
            "counts_for_gate": True,
            "gate_ineligible_reasons": [],
            "failures": [],
        }
        orig_write = mod.write_report
        fired = [False]

        def write_with_signal(d: str, text: str) -> None:
            orig_write(d, text)
            if not fired[0]:
                fired[0] = True
                mod.SIGNALS.handler(signal.SIGTERM)

        out = io.StringIO()
        with (
            mock.patch.object(mod, "run_local", return_value=fake_rep),
            mock.patch.object(mod, "write_report", write_with_signal),
            mock.patch("sys.stdout", new=out),
            mock.patch("sys.stderr", new=io.StringIO()),
        ):
            rc = mod.main(["--kubeconfig", "k", "--report-out", str(dest)])
        printed = json.loads(out.getvalue())
        on_disk = json.loads(dest.read_text(encoding="utf-8"))
        return (
            rc == 1
            and printed["verdict"] == "FAIL"
            and printed["counts_for_gate"] is False
            and on_disk["verdict"] == "FAIL"
            and on_disk["counts_for_gate"] is False
        )


def p_r2_p1_10_signal_during_write_report_safe(mod: Any) -> bool:
    try:
        return p_r2_p1_10_signal_during_write_report(mod)
    except BaseException:  # noqa: BLE001 - an escaping Interrupted fails the probe
        return False
    finally:
        mod.SIGNALS.reset()


def p_r2_p1_11_takeover_error_no_secret_leak(mod: Any) -> bool:
    _, _, rep = run_scenario(mod, native=True, require_native_yield=True, bugs=("takeover_returns_native_doc_400",))
    text = json.dumps(rep)
    return rep["verdict"] == "FAIL" and "TOPSECRET-NATIVE-ANNOTATION" not in text and "TOPSECRET-OWNER-LABEL" not in text


def p_r2_p1_11_create_error_no_secret_leak(mod: Any) -> bool:
    _, _, rep = run_scenario(mod, bugs=(f"create_500_secret:{DEPLOY}",))
    text = json.dumps(rep)
    return rep["verdict"] == "FAIL" and "TOPSECRET-CREATE-BODY" not in text and "InternalError" in text


# --- Astra R3 P1-1 .. P1-8 mutation probes ---------------------------------


def _scoped_pair(seq_review: int, seq_front: int, allowed: bool = True) -> list[dict[str, Any]]:
    return [
        audit_line(seq_review, MS_SA, "create", "authorization.k8s.io", "subjectaccessreviews", "", "allow", 201, {**SCOPED_REVIEW, "allowed": allowed}),
        audit_line(seq_front, SCOPED, "list", "metrics.k8s.io", "pods", "kube-system", "allow", 200),
    ]


def p_r3_p1_1_unknown_key_rejected(mod: Any) -> bool:
    recs = _scoped_pair(1, 2)
    recs[0]["requestObject"] = {"spec": {"user": SCOPED}}  # not the shipped schema
    return mod.parse_audit_record(recs[0]) is None and mod.judge_forwarding_window(recs, SCOPED, "pods", "kube-system", "list", True)["state"] == "unproven"


def p_r3_p1_1_front_before_review_unproven(mod: Any) -> bool:
    ok = mod.judge_forwarding_window(_scoped_pair(1, 2), SCOPED, "pods", "kube-system", "list", True)["state"] == "proven"
    return ok and mod.judge_forwarding_window(_scoped_pair(2, 1), SCOPED, "pods", "kube-system", "list", True)["state"] == "unproven"


def p_r3_p1_1_denied_review_never_proves_allowed(mod: Any) -> bool:
    return mod.judge_forwarding_window(_scoped_pair(1, 2, allowed=False), SCOPED, "pods", "kube-system", "list", True)["state"] == "unproven"


def p_r3_p1_1_wrong_target_unproven(mod: Any) -> bool:
    recs = _scoped_pair(1, 2)
    recs[0]["accessReview"]["namespace"] = ""  # a cluster-wide review never proves a namespaced probe
    return mod.judge_forwarding_window(recs, SCOPED, "pods", "kube-system", "list", True)["state"] == "unproven"


def p_r3_p1_2_resources_listed_once(mod: Any) -> bool:
    cols, errs = mod.discover_namespaced_collections(FakeCluster(FakeClock()))
    keys = [(c[0], c[1]) for c in cols]
    return not errs and len(keys) == len(set(keys)) and ("example.com", "gadgets") in keys and keys.count(("example.com", "widgets")) == 1


def p_r3_p1_3_foreign_writer_survives_shared(mod: Any) -> bool:
    fc, _, rep = run_scenario(mod, bugs=("foreign_writer_during_teardown",), exclusive=False)
    return (
        f"{GATE_NS_PATH}/configmaps/late-foreign" in fc.objs
        and ("DELETE", GATE_NS_PATH) not in fc.writes()
        and rep["counts_for_gate"] is False
        and any(r.startswith("shared cluster: gate namespace kept") for r in rep["gate_ineligible_reasons"])
    )


def p_r3_p1_4_wrong_kind_rejected(mod: Any) -> bool:
    doc = {"kind": "Status", "apiVersion": "v1", "items": []}
    return mod.native_metrics_proof(200, doc, "PodMetricsList", [NODE])["valid"] is False


def p_r3_p1_5_failures_are_reasons(mod: Any) -> bool:
    _, _, rep = run_scenario(mod, native=True, require_native_yield=True, bugs=("top_breaks_after_scale",))
    return rep["counts_for_gate"] is False and bool(rep["failures"]) and all(f"failure: {f}" in rep["gate_ineligible_reasons"] for f in rep["failures"])


def p_r3_p1_5_host_failure_fails(mod: Any) -> bool:
    rep = mod.finalize_report(native_pass_ev(), {"host_failures": ["release server process group is not verifiably gone"]}, True)
    return rep["verdict"] == "FAIL" and rep["counts_for_gate"] is False and "release server process group is not verifiably gone" in rep["failures"]


_PASS_REP = {"gate": h.GATE, "verdict": "PASS", "counts_for_gate": True, "gate_ineligible_reasons": [], "failures": []}


def _main_with(mod: Any, run_local: Callable[[Any], Any], dest: pathlib.Path | None, stdout: Any, extra: tuple[Any, ...] = ()) -> int | None:
    """Run `main` with a stubbed gate; None when anything escapes it."""
    argv = ["--kubeconfig", "k"] + (["--report-out", str(dest)] if dest is not None else [])
    try:
        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.object(mod, "run_local", run_local))
            stack.enter_context(mock.patch("sys.stdout", new=stdout))
            stack.enter_context(mock.patch("sys.stderr", new=io.StringIO()))
            for cm in extra:
                stack.enter_context(cm)
            return mod.main(argv)
    except BaseException:  # noqa: BLE001 - an escaping exception is a failed probe
        return None
    finally:
        mod.SIGNALS.reset()


def _deferred_pass(mod: Any) -> Callable[[Any], Any]:
    def run_local(_args: Any) -> dict[str, Any]:
        mod.SIGNALS.enter_final()  # what run_local's finally does
        return copy.deepcopy(_PASS_REP)

    return run_local


def p_r3_p1_6_write_oserror_fails(mod: Any) -> bool:
    with tempfile.TemporaryDirectory() as td:
        dest = pathlib.Path(td) / "r.json"
        out = io.StringIO()

        def boom(*_a: Any, **_k: Any) -> Any:
            raise OSError(28, "No space left on device")

        rc = _main_with(mod, _deferred_pass(mod), dest, out, (mock.patch.object(mod.os, "fsync", boom),))
        if rc is None:
            return False
        printed = json.loads(out.getvalue())
        return (
            rc == 1
            and printed["verdict"] == "FAIL"
            and printed["counts_for_gate"] is False
            and any(r.startswith("report publication failed") for r in printed["gate_ineligible_reasons"])
            and os.listdir(td) == []
        )


class _BrokenStdout(io.StringIO):
    def write(self, s: str) -> int:
        raise BrokenPipeError(32, "Broken pipe")


def p_r3_p1_6_broken_pipe(mod: Any) -> bool:
    rc_no_file = _main_with(mod, _deferred_pass(mod), None, _BrokenStdout())
    with tempfile.TemporaryDirectory() as td:
        dest = pathlib.Path(td) / "r.json"
        rc_file = _main_with(mod, _deferred_pass(mod), dest, _BrokenStdout())
        on_disk = json.loads(dest.read_text(encoding="utf-8")) if dest.exists() else {}
    # Nothing published the PASS -> 1; the file carries it -> 0 (they agree).
    return rc_no_file == 1 and rc_file == 0 and on_disk.get("verdict") == "PASS"


def p_r3_p1_6_withdraw_revoked_report(mod: Any) -> bool:
    with tempfile.TemporaryDirectory() as td:
        dest = pathlib.Path(td) / "r.json"
        orig = mod.write_report
        calls = [0]

        def write_then_fail(d: str, text: str) -> tuple[int, int]:
            calls[0] += 1
            if calls[0] == 1:
                ident = orig(d, text)
                mod.SIGNALS.handler(signal.SIGTERM)  # deferred: forces a second round
                return ident
            raise OSError(5, "Input/output error")

        out = io.StringIO()
        rc = _main_with(mod, _deferred_pass(mod), dest, out, (mock.patch.object(mod, "write_report", write_then_fail),))
        if rc is None or not out.getvalue():
            return False
        printed = json.loads(out.getvalue())
        return rc == 1 and printed["verdict"] == "FAIL" and not dest.exists()


def p_r3_p1_6_signal_during_finalization(mod: Any) -> bool:
    def run_local(_args: Any) -> dict[str, Any]:
        mod.SIGNALS.enter_final()
        mod.SIGNALS.handler(signal.SIGTERM)  # during host cleanup / finalize_report
        return copy.deepcopy(_PASS_REP)

    with tempfile.TemporaryDirectory() as td:
        dest = pathlib.Path(td) / "r.json"
        out = io.StringIO()
        rc = _main_with(mod, run_local, dest, out)
        if rc is None or not dest.exists():
            return False
        printed, on_disk = json.loads(out.getvalue()), json.loads(dest.read_text(encoding="utf-8"))
        return rc == 1 and printed == on_disk and printed["verdict"] == "FAIL" and "run cancelled by SIGTERM" in printed["gate_ineligible_reasons"]


class _SignallingStdout(io.StringIO):
    def __init__(self, mod: Any) -> None:
        super().__init__()
        self.mod = mod

    def write(self, s: str) -> int:
        self.mod.SIGNALS.handler(signal.SIGTERM)
        return super().write(s)


def p_r3_p1_6_signal_after_commit_agrees(mod: Any) -> bool:
    with tempfile.TemporaryDirectory() as td:
        dest = pathlib.Path(td) / "r.json"
        out = _SignallingStdout(mod)
        rc = _main_with(mod, _deferred_pass(mod), dest, out)
        if rc is None or not dest.exists():
            return False
        printed, on_disk = json.loads(out.getvalue()), json.loads(dest.read_text(encoding="utf-8"))
        return printed == on_disk and rc == (0 if printed["verdict"] == "PASS" else 1)


def p_r3_p1_6_enter_final_survives_signal(mod: Any) -> bool:
    st = mod.SignalState()
    real_enter = st.enter
    fired = [False]

    def enter() -> None:
        if not fired[0]:
            fired[0] = True
            st.handler(signal.SIGTERM)  # lands just before the depth is raised
        real_enter()

    st.enter = enter  # type: ignore[method-assign]
    try:
        st.enter_final()
    except BaseException:  # noqa: BLE001
        return False
    return st.depth == 1 and st.received == [signal.SIGTERM]


def _renamed_pin(mod: Any, td: str, move_parent: bool) -> tuple[list[str], pathlib.Path]:
    mi = pathlib.Path(td) / "mountinfo"
    mi.write_bytes(mountinfo_line(b"/proc"))
    parent = pathlib.Path(td) / "work"
    parent.mkdir()
    d = mod.make_pinned_tempdir("creds-", parent)
    (d.path / "admin.key").write_text("TOPSECRET", encoding="utf-8")
    (d.path / "sub").mkdir()
    (d.path / "sub" / "token").write_text("TOPSECRET", encoding="utf-8")
    if move_parent:
        os.rename(parent, pathlib.Path(td) / "work-moved")
        moved = pathlib.Path(td) / "work-moved" / d.path.name
    else:
        moved = parent / "renamed"
        os.rename(d.path, moved)
    try:
        return mod.safe_rmtree(d, mi), moved
    finally:
        d.close()


def p_r3_p1_7_renamed_dir_fails(mod: Any) -> bool:
    with tempfile.TemporaryDirectory() as td:
        errs, moved = _renamed_pin(mod, td, False)
        return any("renamed or moved while pinned" in e and "NOT removed" in e for e in errs) and moved.is_dir() and os.listdir(moved) == []


def p_r3_p1_7_parent_renamed_fails(mod: Any) -> bool:
    with tempfile.TemporaryDirectory() as td:
        errs, moved = _renamed_pin(mod, td, True)
        return any("renamed or moved while pinned" in e for e in errs) and moved.is_dir() and os.listdir(moved) == []


@contextlib.contextmanager
def _kernfs_nlink(mod: Any, pin: Any) -> Any:
    """Linux 6.12 kernfs: `fstat` on a pinned cgroup FD keeps reporting
    `st_nlink == 2` (subdirs + 2) even after a successful `rmdir`."""
    real_fstat = os.fstat
    fd = pin.fd

    def fstat(f: int) -> os.stat_result:
        st = real_fstat(f)
        if f != fd:
            return st
        fields = list(st)
        fields[3] = 2
        return os.stat_result(fields)

    with mock.patch.object(mod.os, "fstat", fstat):
        yield


def _owned_cgroup_cluster(mod: Any, td: str) -> tuple[Any, Any]:
    mi = pathlib.Path(td) / "mountinfo"
    mi.write_bytes(mountinfo_line(b"/proc"))
    cl = object.__new__(mod.NodeLocalCluster)
    cl.teardown, cl.proc, cl.cd, cl.log_fh, cl.prev_ip_fwd, cl.rt_dir = {}, None, None, None, None, None
    cl.cg_root, cl.cg_parent, cl.mountinfo, cl.launch_in_progress = pathlib.Path(td), None, mi, False
    cl.create_owned_cgroup("rk-msa-cg")
    return cl, cl.cg_parent


def p_r4_kernfs_cgroup_cleanup_passes(mod: Any) -> bool:
    with tempfile.TemporaryDirectory() as td:
        cl, cg = _owned_cgroup_cluster(mod, td)
        try:
            with _kernfs_nlink(mod, cg):
                tdn = cl.stop()
            return "cgroup_error" not in tdn and not cg.path.exists() and cg.fd == -1
        finally:
            cg.close()


def _cgroup_with_rmdir(mod: Any, rmdir: Callable[..., None]) -> tuple[dict[str, Any], bool]:
    with tempfile.TemporaryDirectory() as td:
        cl, cg = _owned_cgroup_cluster(mod, td)
        try:
            with _kernfs_nlink(mod, cg), mock.patch.object(mod.os, "rmdir", rmdir):
                tdn = cl.stop()
            return tdn, cg.fd >= 0
        finally:
            cg.close()


def p_r4_cgroup_entry_remaining_fails(mod: Any) -> bool:
    real_rmdir = os.rmdir

    def rmdir_then_replace(name: Any, *, dir_fd: int | None = None) -> None:
        real_rmdir(name, dir_fd=dir_fd)
        os.mkdir(name, 0o700, dir_fd=dir_fd)  # another cgroup now sits at the name

    def rmdir_noop(name: Any, *, dir_fd: int | None = None) -> None:
        return None  # reported success, entry (the pinned dir itself) still there

    replaced, kept1 = _cgroup_with_rmdir(mod, rmdir_then_replace)
    stayed, kept2 = _cgroup_with_rmdir(mod, rmdir_noop)
    return (
        "replaced by another entry" in str(replaced.get("cgroup_error"))
        and "still present after rmdir" in str(stayed.get("cgroup_error"))
        and kept1
        and kept2
    )


def p_r4_cgroup_rmdir_failure_fails(mod: Any) -> bool:
    def rmdir_busy(name: Any, *, dir_fd: int | None = None) -> None:
        raise OSError(errno.EBUSY, os.strerror(errno.EBUSY))

    tdn, kept = _cgroup_with_rmdir(mod, rmdir_busy)
    return "could not be removed" in str(tdn.get("cgroup_error")) and kept


def p_r4_dropped_groups_fail_e2e(mod: Any) -> bool:
    _, _, rep = run_scenario(mod, native=True, require_native_yield=True, bugs=("drop_forwarded_groups",), observe_forwarding=True)
    return (
        rep["verdict"] != "PASS"
        and rep["counts_for_gate"] is False
        and rep["exit_criteria"]["front-proxy identity forwarding"] == "failed"
    )


def p_r4_empty_review_groups_fail(mod: Any) -> bool:
    recs = _scoped_pair(1, 2)
    recs[0]["accessReview"]["groups"] = []  # Astra's case: front end 3 groups, backend reviewed none
    w = mod.judge_forwarding_window(recs, SCOPED, "pods", "kube-system", "list", True)
    ev = mod.evaluate_forwarding([w, mod.judge_forwarding_window(_scoped_pair(3, 4, allowed=False)[1:], SCOPED, "pods", "kube-system", "list", False)], "audit")
    return w["state"] == "failed" and ev["state"] == "failed" and ev["matched"] is False


def p_r4_widened_review_groups_fail(mod: Any) -> bool:
    recs = _scoped_pair(1, 2)
    recs[0]["accessReview"]["groups"] = sa_groups(SCOPED) + ["system:masters"]
    return mod.judge_forwarding_window(recs, SCOPED, "pods", "kube-system", "list", True)["state"] == "failed"


def p_r4_front_groups_checked(mod: Any) -> bool:
    recs = _scoped_pair(1, 2)
    recs[1]["user"]["groups"] = ["system:authenticated"]  # front end did not authenticate the scoped SA's groups
    return mod.judge_forwarding_window(recs, SCOPED, "pods", "kube-system", "list", True)["state"] == "unproven"


def _run_cmd_signal_probe(mod: Any, patch_leave: bool) -> bool:
    mod.SIGNALS.reset()
    real_popen, real_leave = subprocess.Popen, mod.SIGNALS.leave
    spawned: list[subprocess.Popen[Any]] = []
    fired = [False]

    def popen(*a: Any, **kw: Any) -> subprocess.Popen[Any]:
        p = real_popen(*a, **kw)
        spawned.append(p)
        if not patch_leave:
            mod.SIGNALS.handler(signal.SIGTERM)  # after fork, before run_cmd holds `proc`
        return p

    def leave() -> None:
        real_leave()
        if mod.SIGNALS.depth == 0 and not fired[0]:
            fired[0] = True
            mod.SIGNALS.handler(signal.SIGTERM)  # the instant deferral is released

    patches = [mock.patch.object(mod.subprocess, "Popen", popen)]
    if patch_leave:
        patches.append(mock.patch.object(mod.SIGNALS, "leave", leave))
    try:
        with contextlib.ExitStack() as stack:
            for cm in patches:
                stack.enter_context(cm)
            try:
                mod.run_cmd(["sh", "-c", "sleep 60 & wait"], dict(os.environ), 30.0)
                return False
            except mod.Interrupted:
                pass
            except BaseException:  # noqa: BLE001
                return False
        return len(spawned) == 1 and spawned[0].returncode is not None and not mod.process_group_alive(spawned[0].pid)
    finally:
        for p in spawned:
            with contextlib.suppress(ProcessLookupError, PermissionError):
                os.killpg(p.pid, signal.SIGKILL)
            with contextlib.suppress(Exception):
                p.communicate(timeout=5)
        mod.SIGNALS.reset()


def p_r3_p1_8_signal_at_leave(mod: Any) -> bool:
    return _run_cmd_signal_probe(mod, True)


def p_r3_p1_8_signal_during_popen(mod: Any) -> bool:
    return _run_cmd_signal_probe(mod, False)


#: (id, exact original snippet (must occur once), replacement, probe). The
#: probe returns True when the harness behaves correctly: it must hold for the
#: original and fail for the mutant ("KILLED").
MUTATIONS: list[tuple[str, str, str, Callable[[Any], bool]]] = [
    ("identity-or-instead-of-and", 'is_rustkube = version_doc.get("gitCommit") == RUSTKUBE_GIT_COMMIT and version_doc.get("compiler")',
     'is_rustkube = version_doc.get("gitCommit") == RUSTKUBE_GIT_COMMIT or version_doc.get("compiler")', p_identity),
    ("control-counts-for-gate", '    if not ident.get("counts_for_gate"):\n        reasons.append', '    if False:\n        reasons.append', p_identity_never_counts),
    ("allow-control-flag-counts", '    if meta.get("allow_control"):\n        reasons.append', '    if False:\n        reasons.append', p_allow_control_flag_never_counts),
    ("foreign-apiservice-adopted", 'return "native" if is_native_apiservice(doc) else "foreign"', 'return "native"', p_foreign),
    ("preexisting-objects-ignored", "        not pre[\"present\"],\n", "        True,\n", p_preexisting),
    ("require-native-unchecked", 'check(pre["apiservice"] == "native", "--require-native-yield', 'check(True, "--require-native-yield', p_require_native),
    ("no-metrics-api-unchecked", 'check(pre["apiservice"] == "absent", "--no-metrics-api', 'check(True, "--no-metrics-api', p_no_metrics_api),
    ("teardown-ignores-ownership", '        if not owned_by(cur, rec["uid"], run_id):\n            return {"path": path, "action": "skipped-not-ours", "attempts": attempt}\n        rv =',
     '        if False:\n            return {"path": path, "action": "skipped-not-ours", "attempts": attempt}\n        rv =', p_stolen_untouched),
    ("scale-ignores-ownership", 'check(st == 200 and owned_by(dep, want_uid, ctx.opts.run_id), "metrics-server Deployment',
     'check(st == 200, "metrics-server Deployment', p_stolen_not_scaled),
    ("delete-without-uid-precondition", '"preconditions": {"uid": rec["uid"], "resourceVersion": rv}, ', "", p_uid_preconditions),
    ("restore-keeps-stock-spec", '"spec": copy.deepcopy(fields.get("spec") or {})}', '"spec": copy.deepcopy(current.get("spec") or {})}', p_happy_native),
    ("available-condition-unjudged", '    if (e.get("condition") or {}).get("status") != "True":\n        f.append(f"APIService never became',
     '    if False:\n        f.append(f"APIService never became', p_bug("slow_first_available")),
    ("apiservice-target-unjudged", '    if not e.get("points_to_stock_service"):\n', "    if False:\n", p_bug("service_rewritten")),
    ("top-node-positivity-unjudged", '        elif not (_positive(row.get("cpu_cores")) and _positive(row.get("memory_bytes"))):\n', "        elif False:\n", p_bug("top_node_zero_cpu")),
    ("raw-node-metrics-unjudged", "    if missing_raw:\n", "    if False:\n", p_bug("zero_node_raw")),
    ("denied-probes-unjudged", "    for d in denied:\n", "    for d in []:\n", p_bug("denied_allowed")),
    ("reader-403-accepted", '    if e.get("reader_nodes_http") != 200 or not e.get("reader_nodes_items"):\n', "    if False:\n", p_bug("reader_denied_nodes")),
    ("anonymous-unjudged", '    if e.get("anonymous_http") not in (401, 403):\n', "    if False:\n", p_bug("anon_ok")),
    ("scale-down-condition-unjudged", '!= "False":\n        f.append(f"APIService did not transition', '== "never":\n        f.append(f"APIService did not transition', p_bug("sticky_available")),
    ("local-fallback-accepted", '    if e.get("down_nodes_http") != 503:\n', "    if False:\n", p_bug("local_fallback")),
    ("recovery-unjudged", '    if e.get("up_top_ok") is not True:\n', "    if False:\n", p_bug("top_breaks_after_scale")),
    ("leftovers-unjudged", '    if td.get("leftovers"):\n', "    if False:\n", p_bug("delete_ignored")),
    ("stale-group-route-accepted", 'if rr.get("apiservice_http") != 404 or rr.get("group_http") != 404:', 'if rr.get("apiservice_http") != 404:', p_bug("stale_route")),
    ("pem-non-ca-accepted", 'check(info["is_ca"], "PEM bundle contains a non-CA', 'check(True, "PEM bundle contains a non-CA', p_non_ca),
    ("pem-expiry-unchecked", 'check(info["not_before"] <= now <= info["not_after"],', "check(True,", p_expired),
    ("empty-username-headers-accepted", '            check(len(val) >= 1, f"`{key}` must not be empty")', "            pass", p_empty_user_headers),
    ("image-repo-not-strict", 'check(repo == MS_REPO, f"metrics-server image must be unmodified', 'check(True, f"metrics-server image must be unmodified', p_lookalike_repo),
    ("evaluate-skips-missing-check", '            f.append(f"check {name} did not run")', "            pass", p_partial_evidence),
    # --- Astra R1 P1-1: gate-counting PASS requires a proven native yield/resume
    ("p1-1-native-not-required", '    if nc != "proven":\n        reasons.append(f"native endpoint yields', '    if False:\n        reasons.append(f"native endpoint yields', p_no_native_never_counts),
    # --- P1-2: raw pod metrics identity + /pods in the outage probe
    ("p1-2-raw-ms-pod-unjudged", '    if not (live and set(e.get("raw_ms_pods_positive") or []) & live):\n', "    if False:\n", p_bug("raw_pods_empty_item")),
    ("p1-2-raw-ms-pod-zero-usage", "    return cpu > 0 and mem > 0", "    return True", p_bug("raw_pods_zero_cpu")),
    ("p1-2-down-pods-unjudged", '    if e.get("down_pods_http") != 503:\n', "    if False:\n", p_bug("pods_local_fallback")),
    ("p1-2-up-endpoints-unjudged", '    if e.get("up_nodes_http") != 200 or e.get("up_pods_http") != 200:\n', "    if False:\n", p_bug("pods_stuck_after_scale")),
    # --- P1-3: identity-scoped authz, backend-observable
    ("p1-3-scoped-200-accepted-for-denied-scope", '        elif sp.get("http") != 403:\n', '        elif sp.get("http") == 200:\n            pass\n        elif sp.get("http") != 403:\n', p_bug_unobserved("rolebinding_cluster_wide")),
    ("p1-3-scoped-200-unjudged", '            if sp.get("http") != 200:\n                f.append(f"identity-scoped SA', '            if False:\n                f.append(f"identity-scoped SA', p_bug("backend_drops_namespace")),
    ("p1-3-sar-consistency-unjudged", '        if sp.get("sar_allowed") is not sp.get("expect_allowed"):\n', "        if False:\n", p_bug("sar_always_allows")),
    ("p1-3-scoped-ms-pod-unjudged", '            if sp.get("http") == 200 and not sp.get("ms_pod_served"):\n', "            if False:\n", p_bug("ns_pods_empty")),
    # --- P1-4: --image override never counts, records its own version
    ("p1-4-override-counts", '    if ms.get("image_overridden"):\n', "    if False:\n", p_override_never_counts),
    ("p1-4-override-undetected", 'overridden = bool(override) and override != pin["image"]', "overridden = False", p_override_detected),
    ("p1-4-override-reports-pinned-version", '        "version": parts["tag"],', '        "version": pin["version"],', p_override_detected),
    # --- P1-5: /scale pinned to UID + resourceVersion, conflict retried after recheck
    ("p1-5-scale-unpinned", '"uid": want_uid, "resourceVersion": rv},', "},", p_replacement_not_scaled),
    ("p1-5-scale-conflict-not-retried", "        if st != 409:\n            return st\n    return st", "        return st\n    return st", p_pass_with("scale_conflict_once")),
    # --- P1-6: DELETE pinned to UID + resourceVersion, conflict re-verified
    ("p1-6-delete-without-rv", '"preconditions": {"uid": rec["uid"], "resourceVersion": rv}', '"preconditions": {"uid": rec["uid"]}', p_untokened_survives),
    ("p1-6-delete-conflict-not-retried", '        if st == 409:\n            continue\n        return {"path": path, "action": "deleted"',
     '        if False:\n            continue\n        return {"path": path, "action": "deleted"', p_pass_with(f"delete_conflict_once:{SERVICE}")),
    # --- P1-7: per-run namespace, preserved when it holds a foreign child
    ("p1-7-fixed-namespace", "return GATE_NS_PREFIX + run_id", 'return GATE_NS_PREFIX.rstrip("-")', p_pass_with("stale_fixed_ns")),
    ("p1-7-foreign-child-ignored", '"preserved-namespace", "foreign": alien} if alien else', '"preserved-namespace", "foreign": alien} if False else', p_ns_preserved(f"race:{GATE_NS_PATH}/serviceaccounts/metrics-denied")),
    ("p1-7-namespace-not-listed", '                found.append(f"{label}/{name}")', "                pass", p_ns_preserved("foreign_child_in_ns")),
    # --- P1-8: pending writes recorded before dispatch, uncertain outcomes reconciled
    ("p1-8-create-recorded-after-dispatch", '        owned.append(rec)\n        st, doc = api.request("POST", p.collection, p.obj)',
     '        st, doc = api.request("POST", p.collection, p.obj)\n        owned.append(rec) if st in (200, 201) else None', p_lost_create_torn_down),
    ("p1-8-create-not-reconciled", '        outcome = reconcile_create(api, rec, run_id)\n        if outcome == "ours":\n            log(f"create',
     '        outcome = "absent"\n        if outcome == "ours":\n            log(f"create', p_lost_create_torn_down),
    ("p1-8-teardown-pending-not-reconciled", '        elif rec["mode"] == "pending-create":\n', '        elif False and rec["mode"] == "pending-create":\n', p_late_commit_torn_down),
    ("p1-8-takeover-recorded-after-dispatch", '            owned.append(rec)\n            st, doc = api.request("PUT", p.path, takeover_body(snap, p.obj, run_id))',
     '            st, doc = api.request("PUT", p.path, takeover_body(snap, p.obj, run_id))\n            owned.append(rec) if st == 200 else None', p_lost_takeover_restored),
    # --- P1-9: restore only taken-over fields; retry 409 after re-verifying ownership
    ("p1-9-restore-conflict-not-retried", '        st, _ = api.request("PUT", path, restore_body(fields, cur))\n        if st == 409:\n            continue',
     '        st, _ = api.request("PUT", path, restore_body(fields, cur))\n        if False:\n            continue', p_restore_conflict_preserves),
    ("p1-9-restore-drops-concurrent-metadata", "        cur = dict(meta.get(key) or {})\n", "        cur = {}\n", p_restore_conflict_preserves),
    ("p1-9-restore-keeps-run-label", "            if v is None:\n                cur.pop(k, None)", "            if False:\n                cur.pop(k, None)", p_happy_native),
    # --- P1-10: exact restore read-back
    ("p1-10-readback-uid", '"original_uid": bool(fields.get("uid")) and meta.get("uid") == fields.get("uid"),', '"original_uid": True,', p_bug_native("restore_new_uid")),
    ("p1-10-readback-spec", '"spec_exact": isinstance(spec, dict) and spec == fields.get("spec") and not spec.get("service"),', '"spec_exact": True,', p_bug_native("restore_spec_drift")),
    ("p1-10-readback-annotation", '"run_annotation_removed": RUN_ID_KEY not in annotations,', '"run_annotation_removed": True,', p_bug_native("restore_keeps_annotation")),
    # --- P1-11: cancellation runs teardown + process-group shutdown first
    ("p1-11-signals-never-deferred", "        if self.depth == 0:\n            raise Interrupted(signum)", "        if True:\n            raise Interrupted(signum)", p_signal_deferred),
    ("p1-11-interrupt-counts", '    if meta.get("interrupted"):\n        reasons.append', '    if False:\n        reasons.append', p_interrupt_never_counts),
    ("p1-11-interrupt-is-exception", "class Interrupted(BaseException):", "class Interrupted(Exception):", p_interrupt_base),
    ("p1-11-group-not-killed", "    for sig in (signal.SIGTERM, signal.SIGKILL):\n        if not process_group_alive(pgid):", "    for sig in ():\n        if not process_group_alive(pgid):", p_process_group_cleared),
    ("p1-11-group-unjudged", '    if nt.get("process_group_clear") is not True:\n', "    if False:\n", p_node_judge_group),
    ("p1-11-runtime-removed-while-alive", '            if not group_clear:\n                td["runtime_dir_error"]', '            if False:\n                td["runtime_dir_error"]', p_runtime_kept_while_group_alive),
    # --- P1-12: raw-bytes mount table, fail closed, realpath + literal, pinned identity
    ("p1-12-mount-table-unreadable-ignored", '        raise GateError(f"cannot read the mount table ({exc.strerror})") from None', "        return []", p_rmtree_refuses_unreadable_mounts),
    ("p1-12-mountinfo-shape-unchecked", 'check(len(fields) >= 10 and sep >= 6 and len(fields) == sep + 4, f"mountinfo record {n} is malformed")', 'check(True, "")', p_malformed_mountinfo),
    ("p1-12-realpath-not-compared", "os.fsencode(os.path.realpath(path))}", "os.fsencode(str(path))}", p_realpath_mount_detected),
    ("p1-12-mounts-ignored", '    if left:\n        return [f"mounts left beneath {path}', '    if False:\n        return [f"mounts left beneath {path}', p_rmtree_refuses_mounted),
    ("p1-12-pin-identity-unchecked", "def _pin_matches(fd: int, pinned: WorkDirPin, mnt_id_fn: Callable[[int], int]) -> bool:\n    st = os.fstat(fd)\n    return (st.st_dev, st.st_ino, mnt_id_fn(fd)) == (pinned.dev, pinned.ino, pinned.mnt_id)",
     "def _pin_matches(fd: int, pinned: WorkDirPin, mnt_id_fn: Callable[[int], int]) -> bool:\n    return True", p_rmtree_refuses_swapped_dir),
    # --- P1-13: --report-out
    ("p1-13-report-follows-symlink", "    if st is not None:\n        check(not stat.S_ISLNK", "    if False:\n        check(not stat.S_ISLNK", p_report_refuses_symlink),
    ("p1-13-report-world-readable", "    fd = os.open(tmp, flags, 0o600)\n    replaced = False\n    try:\n        os.fchmod(fd, 0o600)", "    fd = os.open(tmp, flags, 0o644)\n    replaced = False\n    try:\n        os.fchmod(fd, 0o644)", p_report_mode_0600),
    # --- P1-14: allowlisted evidence, redacted stderr
    ("p1-14-preflight-not-allowlisted", '        out["preflight"] = {k: ev["preflight"][k] for k in PUBLIC_PREFLIGHT_KEYS if k in ev["preflight"]}', '        out["preflight"] = ev["preflight"]', p_preflight_allowlist),
    ("p1-14-evidence-not-allowlisted", "    out: dict[str, Any] = {k: ev[k] for k in PUBLIC_EVIDENCE_KEYS if k in ev}", "    out: dict[str, Any] = dict(ev)", p_toplevel_allowlist),
    ("p1-14-stderr-not-redacted", '"stderr_tail": tail(redact_text(res.get("stderr") or ""), 600),', '"stderr_tail": tail(res.get("stderr") or "", 600),', p_stderr_redacted),
    ("p1-14-report-not-redacted", "    return redact_obj(json.loads(json.dumps(report, default=str)))", "    return json.loads(json.dumps(report, default=str))", p_report_redacted),
    # --- Astra R2 P1-1: backend-originated identity forwarding evidence
    ("r2-p1-1-forwarding-not-required-for-gate", '    if fc != "proven":\n        reasons.append(f"front-proxy identity forwarding:', '    if False:\n        reasons.append(f"front-proxy identity forwarding:', p_r2_p1_1_unobserved_never_counts),
    ("r2-p1-1-mismatched-forward-unjudged", '    if fwd.get("state") == "failed":\n        f.append(f"identity forwarding evidence failed:', '    if False:\n        f.append(f"identity forwarding evidence failed:', p_r2_p1_1_privileged_forward_fails),
    ("r2-p1-1-sar-actor-unchecked", '        r["user"] == MS_SA_USER\n        and r["resource_request"]\n        and r["verb"] == "create"', '        r["resource_request"]\n        and r["verb"] == "create"', p_r2_p1_1_admin_sar_ignored),
    # --- Astra R2 P1-2: every scoped kube-system pod-metrics item checked
    ("r2-p1-2-foreign-ns-pod-unjudged", '            if sp.get("http") == 200 and not sp.get("all_items_in_namespace"):\n', "            if False:\n", p_r2_p1_2_scoped_foreign_ns_rejected),
    # --- Astra R2 P1-3: native /pods probed before, during outage, and after restore
    ("r2-p1-3-native-pods-before-unchecked", '        and (pre.get("native_pods_before") or {}).get("valid") is True\n', "", p_r2_p1_3_native_pods_before),
    ("r2-p1-3-native-pods-outage-unchecked", '        and scale.get("down_pods_http") == 503\n', "", p_r2_p1_3_pods_fallback_not_proven),
    ("r2-p1-3-native-pods-resume-unchecked", '                and pods["valid"] is True\n', "", p_r2_p1_3_native_pods_resume),
    # --- Astra R2 P1-4: dynamic discovery + pending-create namespace preservation
    ("r2-p1-4-apis-discovery-skipped", '    st, groups_doc = api.request("GET", "/apis")', '    st, groups_doc = 200, {"groups": []}', p_r2_p1_4_discovered_cr_preserved),
    ("r2-p1-4-discovery-errors-ignored", "    found = list(disc_errs)\n", "    found = []\n", p_r2_p1_4_incomplete_discovery_preserved),
    ("r2-p1-4-pending-ns-skips-preservation", "                    act = delete_gate_namespace(api, rec, run_id, foreign, exclusive) if path == ns_path else delete_owned(api, rec, run_id)",
     "                    act = delete_owned(api, rec, run_id)", p_r2_p1_4_pending_ns_preserves_foreign),
    # --- Astra R2 P1-5: live APIService read-back before deleting backend + unclean teardown != counts_for_gate
    ("r2-p1-5-live-apiservice-not-checked", '    if isinstance(svc, dict) and svc.get("namespace") == MS_NS and svc.get("name") == MS_NAME:\n        return True, f"still references {MS_NS}/{MS_NAME}"',
     '    if False:\n        return True, f"still references {MS_NS}/{MS_NAME}"', p_r2_p1_5_skipped_not_ours_preserves_backend),
    ("r2-p1-5-delete-202-not-rechecked", '            if a == "deleted" and still_targets:\n', "            if False:\n", p_r2_p1_5_delete_202_stuck_preserves_backend),
    ("r2-p1-5-unclean-teardown-counts", '    if judge_teardown(ev.get("teardown"), ev.get("owned") or []):\n        reasons.append("teardown is unclean")',
     '    if False:\n        reasons.append("teardown is unclean")', p_r2_p1_5_unclean_teardown_never_counts),
    # --- Astra R2 P1-6: uncertain writes reconciled through deadline & unresolved fails
    ("r2-p1-6-uncertain-not-repolled", "        for rec, act in uncertain:\n", "        for rec, act in []:\n", p_r2_p1_6_late3_caught_and_deleted),
    ("r2-p1-6-unresolved-marked-handled", 'HANDLED = frozenset({"deleted", "restored-native"})', 'HANDLED = frozenset({"deleted", "restored-native", "unresolved-create"})', p_r2_p1_6_unresolved_unhandled_in_judge),
    ("r2-p1-6-unresolved-not-finalized", '    for rec, act in uncertain:\n        path = rec["path"]\n        last_outcome =',
     '    for rec, act in []:\n        path = rec["path"]\n        last_outcome =', p_r2_p1_6_unresolved_create_fails),
    # --- Astra R2 P1-7: child refusal keeps parent + same-dev bind mount mnt_id check
    ("r2-p1-7-child-refusal-still-deletes-work", '    elif child_refused:\n        host_failures.append("work dir kept: a child directory could not be safely removed")',
     '    elif False:\n        host_failures.append("work dir kept: a child directory could not be safely removed")', p_r2_p1_7_child_refusal_keeps_work),
    ("r2-p1-7-same-dev-mnt-id-unchecked", "                if cst.st_dev != expected_dev or child_mnt_id != expected_mnt_id:\n", "                if cst.st_dev != expected_dev:\n", p_r2_p1_7_same_dev_bind_mount_refused),
    # --- Astra R2 P1-8: cg_parent recorded ONLY after mkdir succeeds
    ("r2-p1-8-cg-parent-set-before-mkdir", "            os.mkdir(cg_path, 0o755)\n            pin = pin_dir(cg_path)\n            self.cg_parent = pin",
     "            self.cg_parent = pin_dir(cg_path) if cg_path.is_dir() else None\n            os.mkdir(cg_path, 0o755)\n            pin = pin_dir(cg_path)\n            self.cg_parent = pin", p_r2_p1_8_existing_cgroup_untouched),
    # --- Astra R2 P1-9: signal deferred across Popen + self.proc assignment
    ("r2-p1-9-popen-not-deferred", "        with SIGNALS.deferred():\n            self.launch_in_progress = True",
     "        with contextlib.nullcontext():\n            self.launch_in_progress = True", p_r2_p1_9_signal_during_popen_stops_group),
    # --- Astra R2 P1-10: re-check deferred cancellation AFTER write_report
    ("r2-p1-10-post-write-signal-unchecked", "        if len(SIGNALS.received) == seen:\n            break\n", "        break\n", p_r2_p1_10_signal_during_write_report),
    # --- Astra R2 P1-11: allowlisted status errors never dump raw doc
    ("r2-p1-11-takeover-error-dumps-doc", 'raise GateError(f"taking over the native APIService failed (HTTP {st}, read-back: {outcome}, {safe_status_summary(doc)})")',
     'raise GateError(f"taking over the native APIService failed (HTTP {st}, read-back: {outcome}): {tail(str(doc), 300)}")', p_r2_p1_11_takeover_error_no_secret_leak),
    ("r2-p1-11-create-error-dumps-doc", 'raise GateError(f"create {p.path} failed (HTTP {st}, read-back: {outcome}, {safe_status_summary(doc)})")',
     'raise GateError(f"create {p.path} failed (HTTP {st}, read-back: {outcome}): {tail(str(doc), 300)}")', p_r2_p1_11_create_error_no_secret_leak),
    # --- Astra R3 P1-1: the shipped audit schema, strictly; review precedes the served response
    ("r3-p1-1-unknown-keys-accepted", "(AUDIT_RECORD_KEYS <= set(rec) <= AUDIT_RECORD_KEYS | AUDIT_OPTIONAL_KEYS)", "(AUDIT_RECORD_KEYS <= set(rec))", p_r3_p1_1_unknown_key_rejected),
    ("r3-p1-1-front-order-unchecked", 'if any(f["seq"] > b["seq"] for b in allowed_reviews for f in front_ok):', "if any(True for b in allowed_reviews for f in front_ok):", p_r3_p1_1_front_before_review_unproven),
    ("r3-p1-1-review-verdict-unchecked", 'allowed_reviews = [r for r in mine if r["review"]["allowed"] is True]', "allowed_reviews = mine", p_r3_p1_1_denied_review_never_proves_allowed),
    ("r3-p1-1-review-namespace-unchecked", '        and review["namespace"] == namespace\n', "", p_r3_p1_1_wrong_target_unproven),
    # --- Astra R3 P1-2: every served version, deduplicated
    ("r3-p1-2-preferred-version-only", "        elif gv not in out:\n            out.append(gv)", "        elif False:\n            out.append(gv)", p_ns_preserved("foreign_v1alpha1_gadget_in_ns")),
    ("r3-p1-2-collections-not-deduplicated", "            if (item[0], item[1]) not in seen:", "            if True:", p_r3_p1_2_resources_listed_once),
    # --- Astra R3 P1-3: never cascade-delete a shared namespace
    ("r3-p1-3-shared-namespace-cascade-deleted", '    if not exclusive:\n        return {"path": rec["path"], "action": "kept-shared-namespace"}',
     '    if False:\n        return {"path": rec["path"], "action": "kept-shared-namespace"}', p_r3_p1_3_foreign_writer_survives_shared),
    ("r3-p1-3-kept-namespace-counts", "    if kept:\n        reasons.append(", "    if False:\n        reasons.append(", p_r3_p1_3_foreign_writer_survives_shared),
    # --- Astra R3 P1-4: native bodies validated before takeover and after restore
    ("r3-p1-4-native-kind-unchecked", '    if doc.get("kind") != kind or doc.get("apiVersion") != METRICS_API_VERSION:', "    if False:", p_r3_p1_4_wrong_kind_rejected),
    ("r3-p1-4-native-nodes-before-unchecked", '        (pre.get("native_nodes_before") or {}).get("valid") is True\n        and', "        True\n        and", p_bug_native("native_empty_body_before")),
    ("r3-p1-4-native-nodes-resume-unchecked", '                and nodes["valid"] is True\n', "", p_bug_native("native_empty_body_after")),
    # --- Astra R3 P1-5: every failure (gate and host) blocks counts_for_gate
    ("r3-p1-5-host-failures-not-failures", "    failures = list(dict.fromkeys(evaluate(ev, require_native_yield) + host_failures))", "    failures = list(dict.fromkeys(evaluate(ev, require_native_yield)))", p_r3_p1_5_host_failure_fails),
    ("r3-p1-5-failures-not-reasons", '    reasons.extend(f"failure: {f}" for f in failures)\n', "", p_r3_p1_5_failures_are_reasons),
    # --- Astra R3 P1-6: single commit point; stdout, file and exit status agree
    ("r3-p1-6-write-oserror-escapes", "            except (GateError, OSError) as exc:\n                write_error = redact_text(str(exc))", "            except GateError as exc:\n                write_error = redact_text(str(exc))", p_r3_p1_6_write_oserror_fails),
    ("r3-p1-6-broken-pipe-escapes", "    except (OSError, ValueError) as exc:\n        _silence_stdout()", "    except ValueError as exc:\n        _silence_stdout()", p_r3_p1_6_broken_pipe),
    ("r3-p1-6-revoked-report-kept", "                    withdraw_report(report_out, published)\n", "                    pass\n", p_r3_p1_6_withdraw_revoked_report),
    ("r3-p1-6-publication-not-deferred", "        SIGNALS.enter()  # run_local already deferred; held through publication\n", "", p_r2_p1_10_signal_during_write_report_safe),
    ("r3-p1-6-enter-final-gives-up", "            except Interrupted:\n                continue", "            except Interrupted:\n                raise", p_r3_p1_6_enter_final_survives_signal),
    # --- Astra R3 P1-7: a renamed/moved pinned dir is emptied via its FD and FAILS
    ("r3-p1-7-renamed-reported-removed", '            return _remove_moved_pin(pinned, mnt_id_fn, rmdir_only, "its pathname no longer names it")', "            return []", p_r3_p1_7_renamed_dir_fails),
    ("r3-p1-7-parent-moved-reported-removed", '        return _remove_moved_pin(pinned, mnt_id_fn, rmdir_only, f"its parent cannot be opened ({exc.strerror})")', "        return []", p_r3_p1_7_parent_renamed_fails),
    ("r3-p1-7-nlink-unchecked", "    if nlink == 0:\n        pinned.close()\n        return []\n    errs = _remove_dir_contents_fd", "    if True:\n        pinned.close()\n        return []\n    errs = _remove_dir_contents_fd", p_r3_p1_7_renamed_dir_fails),
    # --- Astra R3 P1-8: run_cmd releases deferral only inside the try that owns the child
    ("r3-p1-8-leave-before-try", "    deferring = True\n    timed_out = False\n    try:\n        deferring = False\n        SIGNALS.leave()\n        SIGNALS.check_pending()\n",
     "    SIGNALS.leave()\n    SIGNALS.check_pending()\n    deferring = False\n    timed_out = False\n    try:\n", p_r3_p1_8_signal_at_leave),
    ("r3-p1-8-popen-not-deferred", "    started = time.monotonic()\n    SIGNALS.enter()\n    try:\n        proc = subprocess.Popen(", "    started = time.monotonic()\n    try:\n        proc = subprocess.Popen(", p_r3_p1_8_signal_during_popen),
    # --- Astra R4 P1 (Rule 5): kernfs cgroup removal judged by rmdir + ENOENT, not st_nlink
    ("r4-cgroup-requires-nlink-zero", "        if rmdir_only:\n            gone = _entry_gone_after_rmdir(parent_fd, pinned)", "        if False:\n            gone = _entry_gone_after_rmdir(parent_fd, pinned)", p_r4_kernfs_cgroup_cleanup_passes),
    ("r4-cgroup-entry-not-rechecked", "            if gone:\n                return [gone]\n", "            if False:\n                return [gone]\n", p_r4_cgroup_entry_remaining_fails),
    ("r4-cgroup-same-inode-accepted", "    if (st.st_dev, st.st_ino) == (pinned.dev, pinned.ino):\n        return f\"{path} is still present after rmdir: not removed\"\n", "", p_r4_cgroup_entry_remaining_fails),
    ("r4-cgroup-replacement-accepted", "    return f\"{path} was replaced by another entry", "    return \"\" if True else f\"{path} was replaced by another entry", p_r4_cgroup_entry_remaining_fails),
    # --- Astra R4 P1 (Rule 5): forwarded groups must equal the scoped SA's groups
    ("r4-review-groups-unchecked", "    bad_groups = [r for r in mine if want_groups is None or frozenset(r[\"review\"][\"groups\"]) != want_groups]", "    bad_groups: list[Any] = []", p_r4_empty_review_groups_fail),
    ("r4-review-groups-unchecked-e2e", "    elif bad_groups:\n", "    elif False:\n", p_r4_dropped_groups_fail_e2e),
    ("r4-review-groups-subset-accepted", "frozenset(r[\"review\"][\"groups\"]) != want_groups]", "not frozenset(r[\"review\"][\"groups\"]) <= want_groups]", p_r4_empty_review_groups_fail),
    ("r4-review-groups-superset-accepted", "    bad_groups = [r for r in mine if want_groups is None or frozenset(r[\"review\"][\"groups\"]) != want_groups]", "    bad_groups = [r for r in mine if want_groups is None or not want_groups <= frozenset(r[\"review\"][\"groups\"])]", p_r4_widened_review_groups_fail),
    ("r4-review-groups-not-parsed", "        review[\"groups\"] = list(ar[\"groups\"])\n", "        review[\"groups\"] = sorted(expected_sa_groups(ar[\"user\"]) or [])\n", p_r4_empty_review_groups_fail),
    ("r4-front-groups-unchecked", " and r[\"status\"] == 200 and frozenset(r[\"groups\"]) == want_groups]", " and r[\"status\"] == 200]", p_r4_front_groups_checked),
    # --- stock metrics-server on the node-local release server: insecureSkipTLSVerify opt-in
    ("node-local-insecure-apiservice-tls-not-passed", "    argv.append(INSECURE_APISERVICE_TLS_FLAG)\n", "", p_node_local_opts_into_insecure_apiservice_tls),
    ("node-local-insecure-apiservice-tls-not-preflighted", "    return [metrics_api_flag(no_metrics_api), INSECURE_APISERVICE_TLS_FLAG]", "    return [metrics_api_flag(no_metrics_api)]", p_insecure_apiservice_tls_preflighted),
    ("help-optional-value-flag-unrecognized", "(\\s|=|,|\\[|$)", "(\\s|=|,|$)", p_real_help_offers_insecure_apiservice_tls),
    # --- a Service-backed APIService is never Available by a stale `Local` reason
    ("available-poll-accepts-stale-local", '    ok = service_backed_available(cond) if want == "True" else cond.get("status") == want', '    ok = cond.get("status") == want', p_stale_local_takeover_waits),
    ("available-judge-accepts-stale-local", '== "True" and not service_backed_available(e.get("condition")):\n', '== "True" and False:\n', p_stale_local_never_available),
    ("service-backed-helper-accepts-local", '    return c.get("status") == "True" and c.get("reason") != "Local"', '    return c.get("status") == "True"', p_stale_local_never_available),
    ("scale-up-judge-accepts-stale-local", '    if not service_backed_available((e.get("up") or {}).get("condition")) or not',
     '    if ((e.get("up") or {}).get("condition") or {}).get("status") != "True" or not', p_bug("stale_local_after_scale")),
]


class TestMutationsKilled(unittest.TestCase):
    def test_probes_hold_for_the_real_harness(self) -> None:
        for mid, _, _, probe in MUTATIONS:
            with self.subTest(mid):
                self.assertTrue(probe(h), f"probe for {mid} fails on the unmutated harness")
        self.assertTrue(p_happy(h))

    def test_every_mutant_is_killed(self) -> None:
        ids = [m[0] for m in MUTATIONS]
        self.assertEqual(len(ids), len(set(ids)))
        for mid, old, new, probe in MUTATIONS:
            with self.subTest(mid):
                self.assertEqual(HARNESS_SRC.count(old), 1, f"{mid}: snippet must occur exactly once")
                mutant = load_variant(HARNESS_SRC.replace(old, new), mid)
                self.assertFalse(probe(mutant), f"mutant {mid} SURVIVED")


if __name__ == "__main__":
    unittest.main()
