#!/usr/bin/env python3
"""Mock HTTPS Kubernetes API server for the test-client-libs-polyglot unit tests.

Stdlib only. Serves just enough of the API, over mTLS and bearer-token TLS,
for the orchestrator (run_polyglot.py) and the real language drivers to run
end to end without a cluster:

* /version (identity is configurable: ``rustkube`` or a K3s-like control),
  /readyz, /api, /apis, /api/v1, /apis/apps/v1, /openapi/v3 (+ api/v1 doc);
* nodes (one Ready node), namespaces, and namespaced configmaps, secrets,
  serviceaccounts and pods with create/get/list/replace/patch/delete;
* list pagination (``limit`` + ``continue``), label selectors, watch with
  ``resourceVersion`` resume over chunked HTTP/1.1;
* merge, strategic-merge (map-only, enough for ConfigMaps) and server-side
  apply patches with ``managedFields``;
* ``serviceaccounts/<name>/token`` (TokenRequest) minting bearer tokens whose
  identity is denied everything but discovery (403 ``Forbidden``), unless the
  server runs with ``rbac_enforced=False`` (used to prove the harness fails);
* pods/log and pods/exec (WebSocket ``v4.channel.k8s.io``) that echo the
  marker strings found in the pod command.

It is a test double, not a conformance reference: it never stands in for
the shipped ``rustkube-server-single`` when a run counts for the gate.

``python3 mock_apiserver.py serve --bind 127.0.0.1:0 --pki-dir D --kubeconfig-out K``
runs it standalone (the boot-path unit test wraps this in a fake server binary).
"""

from __future__ import annotations

import argparse
import base64
import copy
import datetime as _dt
import hashlib
import json
import os
import re
import secrets
import signal
import socket
import ssl
import subprocess
import sys
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

RUSTKUBE_VERSION = {
    "major": "1", "minor": "37", "emulationMajor": "1", "emulationMinor": "37",
    "minCompatibilityMajor": "1", "minCompatibilityMinor": "36",
    "gitVersion": "v1.37.3", "gitCommit": "rustkube", "gitTreeState": "clean",
    "buildDate": "1970-01-01T00:00:00Z", "goVersion": "rustc", "compiler": "rustc",
    "platform": "linux/amd64",
}
CONTROL_VERSION = {
    "major": "1", "minor": "37", "gitVersion": "v1.37.3+k3s1",
    "gitCommit": "0123456789abcdef0123456789abcdef01234567", "gitTreeState": "clean",
    "buildDate": "2026-11-20T00:00:00Z", "goVersion": "go1.25.4", "compiler": "gc",
    "platform": "linux/amd64",
}

NAMESPACED = {
    "configmaps": ("ConfigMap", "configmap"),
    "secrets": ("Secret", "secret"),
    "serviceaccounts": ("ServiceAccount", "serviceaccount"),
    "pods": ("Pod", "pod"),
}
MARKER_RE = re.compile(r"echo\s+['\"]?([A-Za-z0-9_.:-]+)")
WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


def _now() -> str:
    return _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def status_body(code: int, reason: str, message: str, details: dict | None = None) -> dict:
    body = {"kind": "Status", "apiVersion": "v1", "metadata": {}, "status": "Failure" if code >= 400 else "Success",
            "message": message, "reason": reason, "code": code}
    if details:
        body["details"] = details
    return body


def json_merge(target: Any, patch: Any) -> Any:
    """RFC 7386 JSON merge patch."""
    if not isinstance(patch, dict):
        return copy.deepcopy(patch)
    out = copy.deepcopy(target) if isinstance(target, dict) else {}
    for k, v in patch.items():
        if v is None:
            out.pop(k, None)
        else:
            out[k] = json_merge(out.get(k), v)
    return out


def match_selector(labels: dict | None, selector: str | None) -> bool:
    if not selector:
        return True
    labels = labels or {}
    for term in selector.split(","):
        term = term.strip()
        if not term:
            continue
        if "!=" in term:
            k, v = term.split("!=", 1)
            if labels.get(k.strip()) == v.strip():
                return False
        elif "=" in term:
            k, v = term.split("=", 1)
            if labels.get(k.strip().rstrip("=")) != v.strip().lstrip("="):
                return False
        elif labels.get(term) is None:
            return False
    return True


def markers_in(argv: list[str]) -> list[str]:
    return MARKER_RE.findall(" ".join(argv))


class MockState:
    def __init__(self, identity: str = "rustkube", rbac_enforced: bool = True, server_addr: str = "127.0.0.1:0") -> None:
        self.lock = threading.Condition()
        self.identity = identity
        self.rbac_enforced = rbac_enforced
        self.anonymous_fallback = False
        self.server_addr = server_addr
        self.rv = 100
        self.objects: dict[tuple[str, str, str], dict] = {}
        self.events: list[tuple[int, str, str, str, dict]] = []
        self.tokens: dict[str, str] = {}
        self.requests: list[dict] = []
        self.closed = False
        # Test fault-injection knobs (all default to normal Kubernetes behavior).
        self.delete_status_code: int = 200
        self.stuck_namespaces: set[str] = set()
        self.delete_polls_before_gone: dict[str, int] = {}
        self.replace_uid_on_delete: set[str] = set()
        # Called (under the lock) with (name, stored object) when a namespace DELETE is accepted, before it is removed or
        # kept terminating: lets a test mutate the terminating object (strip labels) or keep it via delete_polls_before_gone.
        self.namespace_delete_hook: Any = None
        self.exec_channel: int = 1
        self.exec_exit_code: int = 0
        self.infinite_continue: bool = False
        self.malformed_404: dict | None = None
        self.openapi_v1_url: str = "/openapi/v3/api/v1?hash=0123ABCD"
        self.namespace_create_status: int = 201  # status for a fresh namespace POST (real apiservers: 201)
        self.namespace_post_existing_status: int | None = None  # answer a POST of an existing name with this + the object
        self.malformed_get: dict[str, Any] = {}  # GET path -> 200 body served verbatim (malformed API shapes)
        self.hang: dict[tuple[str, str], float] = {}  # (method, path or "*suffix") -> seconds to hang before a 504

    def next_rv(self) -> int:
        self.rv += 1
        return self.rv

    def emit(self, typ: str, plural: str, ns: str, obj: dict) -> None:
        self.events.append((int(obj["metadata"]["resourceVersion"]), plural, ns, typ, copy.deepcopy(obj)))
        self.lock.notify_all()

    def version(self) -> dict:
        return dict(RUSTKUBE_VERSION if self.identity == "rustkube" else CONTROL_VERSION)


def _ws_frame(opcode: int, payload: bytes) -> bytes:
    head = bytes([0x80 | opcode])
    n = len(payload)
    if n < 126:
        head += bytes([n])
    elif n < 65536:
        head += bytes([126]) + n.to_bytes(2, "big")
    else:
        head += bytes([127]) + n.to_bytes(8, "big")
    return head + payload


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "rk-polyglot-mock"
    state: MockState  # set on the subclass by MockServer

    def log_message(self, fmt: str, *args: Any) -> None:  # quiet
        pass

    # ---- plumbing -------------------------------------------------------
    def _user(self) -> str | None:
        auth = self.headers.get("Authorization", "")
        if auth.startswith("Bearer "):
            if self.state.anonymous_fallback:
                return "system:anonymous"
            return self.state.tokens.get(auth[7:].strip())
        try:
            cert = self.connection.getpeercert()
        except (AttributeError, ValueError):
            cert = None
        if cert:
            for rdn in cert.get("subject", ()):
                for k, v in rdn:
                    if k == "commonName":
                        return v
            return "cert-user"
        return None

    def _send_json(self, code: int, obj: Any, extra: dict | None = None) -> None:
        data = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def _send_text(self, code: int, text: str) -> None:
        data = text.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _status(self, code: int, reason: str, message: str) -> None:
        self._send_json(code, status_body(code, reason, message))

    def _body(self) -> bytes:
        if "chunked" in (self.headers.get("Transfer-Encoding") or "").lower():  # client-java sends PATCH bodies chunked
            out = b""
            while True:
                size = int(self.rfile.readline().split(b";")[0].strip() or b"0", 16)
                if size == 0:
                    while self.rfile.readline() not in (b"\r\n", b"\n", b""):
                        pass
                    return out
                out += self.rfile.read(size)
                self.rfile.readline()
        n = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(n) if n else b""

    def _json_body(self) -> Any:
        raw = self._body()
        try:
            return json.loads(raw or b"null")
        except ValueError:
            return _MALFORMED

    # ---- dispatch -------------------------------------------------------
    def do_GET(self) -> None:
        self._dispatch("GET")

    def do_POST(self) -> None:
        self._dispatch("POST")

    def do_PUT(self) -> None:
        self._dispatch("PUT")

    def do_PATCH(self) -> None:
        self._dispatch("PATCH")

    def do_DELETE(self) -> None:
        self._dispatch("DELETE")

    def _dispatch(self, method: str) -> None:
        url = urlsplit(self.path)
        path = url.path.rstrip("/") or "/"
        q = {k: v[-1] for k, v in parse_qs(url.query, keep_blank_values=True).items()}
        qall = parse_qs(url.query, keep_blank_values=True)
        user = self._user()
        with self.state.lock:
            self.state.requests.append({"method": method, "path": path, "query": url.query, "user": user,
                                        "content_type": self.headers.get("Content-Type", ""),
                                        "accept": self.headers.get("Accept", "")})
        if path in ("/readyz", "/livez", "/healthz"):
            return self._send_text(200, "ok")
        with self.state.lock:
            hang = self.state.hang.get((method, path)) or next(
                (v for (m, k), v in self.state.hang.items() if m == method and k.startswith("*") and path.endswith(k[1:])), None)
            bad = self.state.malformed_get.get(path) if method == "GET" else None
        if hang:
            deadline = time.monotonic() + hang
            with self.state.lock:
                while not self.state.closed and time.monotonic() < deadline:
                    self.state.lock.wait(0.2)
            return self._status(504, "Timeout", "hung by test")
        if bad is not None:
            return self._send_json(200, bad)
        if user is None:
            return self._status(401, "Unauthorized", "Unauthorized")
        if path == "/apis/authentication.k8s.io/v1/selfsubjectreviews" and method == "POST":
            return self._self_subject_review(user)
        if (user.startswith("system:serviceaccount:") or user == "system:anonymous") and self.state.rbac_enforced and not self._discovery_path(path):
            return self._status(403, "Forbidden", f'{path} is forbidden: User "{user}" cannot {method.lower()} this resource')
        try:
            self._route(method, path, q, qall)
        except _Halt:
            pass

    def _self_subject_review(self, user: str) -> None:
        _ = self._json_body()
        if user == "system:anonymous":
            groups = ["system:unauthenticated"]
        elif user.startswith("system:serviceaccount:"):
            parts = user.split(":")
            ns = parts[2] if len(parts) > 2 else ""
            groups = ["system:serviceaccounts", f"system:serviceaccounts:{ns}", "system:authenticated"]
        else:
            groups = ["system:masters", "system:authenticated"]
        return self._send_json(201, {
            "apiVersion": "authentication.k8s.io/v1",
            "kind": "SelfSubjectReview",
            "metadata": {"creationTimestamp": None},
            "status": {"userInfo": {"username": user, "groups": groups}},
        })

    @staticmethod
    def _discovery_path(path: str) -> bool:
        return path in ("/version", "/api", "/apis", "/api/v1") or path.startswith("/apis/") and path.count("/") <= 3 \
            or path.startswith("/openapi/")

    def _route(self, method: str, path: str, q: dict, qall: dict) -> None:
        st = self.state
        parts = [p for p in path.split("/") if p]
        if path == "/version":
            return self._send_json(200, st.version())
        if path == "/api":
            return self._send_json(200, {"kind": "APIVersions", "versions": ["v1"],
                                         "serverAddressByClientCIDRs": [{"clientCIDR": "0.0.0.0/0", "serverAddress": st.server_addr}]})
        if path == "/apis":
            return self._send_json(200, {"kind": "APIGroupList", "apiVersion": "v1", "groups": [
                {"name": "apps", "versions": [{"groupVersion": "apps/v1", "version": "v1"}],
                 "preferredVersion": {"groupVersion": "apps/v1", "version": "v1"}}]})
        if path == "/api/v1":
            res = [{"name": "namespaces", "singularName": "namespace", "namespaced": False, "kind": "Namespace",
                    "verbs": ["create", "delete", "get", "list", "patch", "update", "watch"]},
                   {"name": "nodes", "singularName": "node", "namespaced": False, "kind": "Node", "verbs": ["get", "list", "watch"]},
                   {"name": "pods/log", "singularName": "", "namespaced": True, "kind": "Pod", "verbs": ["get"]},
                   {"name": "pods/exec", "singularName": "", "namespaced": True, "kind": "PodExecOptions", "verbs": ["create", "get"]},
                   {"name": "serviceaccounts/token", "singularName": "", "namespaced": True, "group": "authentication.k8s.io",
                    "version": "v1", "kind": "TokenRequest", "verbs": ["create"]}]
            for plural, (kind, singular) in NAMESPACED.items():
                res.append({"name": plural, "singularName": singular, "namespaced": True, "kind": kind,
                            "verbs": ["create", "delete", "deletecollection", "get", "list", "patch", "update", "watch"]})
            return self._send_json(200, {"kind": "APIResourceList", "apiVersion": "v1", "groupVersion": "v1", "resources": res})
        if path == "/apis/apps/v1":
            return self._send_json(200, {"kind": "APIResourceList", "apiVersion": "v1", "groupVersion": "apps/v1", "resources": [
                {"name": "deployments", "singularName": "deployment", "namespaced": True, "kind": "Deployment",
                 "verbs": ["create", "delete", "get", "list", "patch", "update", "watch"]}]})
        if path == "/openapi/v3":
            if "json" not in self.headers.get("Accept", "application/json") and "*/*" not in self.headers.get("Accept", ""):
                return self._status(406, "NotAcceptable", "only application/json")
            return self._send_json(200, {"paths": {"api/v1": {"serverRelativeURL": st.openapi_v1_url},
                                                   "apis/apps/v1": {"serverRelativeURL": "/openapi/v3/apis/apps/v1?hash=4567CDEF"}}})
        if path == "/openapi/v3/api/v1":
            return self._send_json(200, {"openapi": "3.0.0", "info": {"title": "Kubernetes", "version": st.version()["gitVersion"]},
                                         "paths": {"/api/v1/namespaces/{namespace}/configmaps": {}},
                                         "components": {"schemas": {
                                             "io.k8s.api.core.v1.ConfigMap": {"type": "object", "properties": {
                                                 "apiVersion": {"type": "string"}, "kind": {"type": "string"},
                                                 "data": {"type": "object", "additionalProperties": {"type": "string", "default": ""}},
                                                 "metadata": {"$ref": "#/components/schemas/io.k8s.apimachinery.pkg.apis.meta.v1.ObjectMeta"}},
                                                 "x-kubernetes-group-version-kind": [{"group": "", "kind": "ConfigMap", "version": "v1"}]}}}})
        if path == "/api/v1/nodes":
            return self._send_json(200, {"kind": "NodeList", "apiVersion": "v1", "metadata": {"resourceVersion": str(st.rv)},
                                         "items": [self._node()]})
        if len(parts) == 4 and parts[:3] == ["api", "v1", "nodes"]:
            return self._send_json(200, self._node()) if parts[3] == "mock-node" else self._status(404, "NotFound", "node not found")
        if parts[:3] == ["api", "v1", "namespaces"]:
            if len(parts) == 3:
                return self._namespaces(method, q)
            ns = parts[3]
            if len(parts) == 4:
                return self._namespace(method, ns)
            plural = parts[4]
            if plural not in NAMESPACED:
                return self._status(404, "NotFound", f"the server could not find the requested resource ({plural})")
            if ("namespaces", "", ns) not in st.objects:
                return self._status(404, "NotFound", f'namespaces "{ns}" not found')
            if len(parts) == 5:
                return self._collection(method, plural, ns, q)
            name = parts[5]
            if len(parts) == 6:
                return self._object(method, plural, ns, name, q)
            sub = parts[6]
            if plural == "serviceaccounts" and sub == "token" and method == "POST":
                return self._token(ns, name)
            if plural == "pods" and sub == "log" and method == "GET":
                return self._log(ns, name)
            if plural == "pods" and sub == "exec" and method in ("GET", "POST"):
                return self._exec(ns, name, qall)
        return self._status(404, "NotFound", "the server could not find the requested resource")

    def _node(self) -> dict:
        return {"kind": "Node", "apiVersion": "v1",
                "metadata": {"name": "mock-node", "uid": "00000000-0000-0000-0000-00000000node", "resourceVersion": "1",
                             "creationTimestamp": "2026-01-01T00:00:00Z"},
                "status": {"conditions": [{"type": "Ready", "status": "True", "reason": "KubeletReady",
                                           "lastHeartbeatTime": "2026-01-01T00:00:00Z", "lastTransitionTime": "2026-01-01T00:00:00Z",
                                           "message": "ready"}]}}

    # ---- generic storage -----------------------------------------------
    def _stamp(self, obj: dict, plural: str, ns: str) -> dict:
        st = self.state
        meta = obj.setdefault("metadata", {})
        meta.setdefault("uid", str(uuid.uuid4()))
        meta.setdefault("creationTimestamp", _now())
        if ns:
            meta["namespace"] = ns
        meta["resourceVersion"] = str(st.next_rv())
        if plural == "pods":
            spec = obj.setdefault("spec", {})
            spec.setdefault("nodeName", "mock-node")
            ctrs = spec.get("containers") or []
            obj["status"] = {"phase": "Running", "podIP": "10.42.0.9", "hostIP": "127.0.0.1", "startTime": meta["creationTimestamp"],
                             "conditions": [{"type": "Ready", "status": "True", "lastTransitionTime": meta["creationTimestamp"]}],
                             "containerStatuses": [{"name": c.get("name", "c"), "image": c.get("image", ""), "imageID": "mock://sha256:0",
                                                    "ready": True, "restartCount": 0, "started": True,
                                                    "containerID": f"mock://{meta['uid']}-{i}",
                                                    "state": {"running": {"startedAt": meta["creationTimestamp"]}}}
                                                   for i, c in enumerate(ctrs)]}
        return obj

    def _namespaces(self, method: str, q: dict) -> None:
        st = self.state
        if method == "GET":
            if q.get("watch") in ("true", "1"):
                return self._status(405, "MethodNotAllowed", "namespace watch not mocked")
            with st.lock:
                items = [copy.deepcopy(o) for (p, _, _), o in sorted(st.objects.items()) if p == "namespaces"
                         and match_selector(o["metadata"].get("labels"), q.get("labelSelector"))]
                return self._send_json(200, {"kind": "NamespaceList", "apiVersion": "v1",
                                             "metadata": {"resourceVersion": str(st.rv)}, "items": items})
        if method == "POST":
            body = self._json_body()
            if not isinstance(body, dict) or not (body.get("metadata") or {}).get("name"):
                return self._status(400, "BadRequest", "namespace name required")
            name = body["metadata"]["name"]
            with st.lock:
                if ("namespaces", "", name) in st.objects:
                    if st.namespace_post_existing_status is not None:
                        return self._send_json(st.namespace_post_existing_status, st.objects[("namespaces", "", name)])
                    return self._status(409, "AlreadyExists", f'namespaces "{name}" already exists')
                body["kind"], body["apiVersion"] = "Namespace", "v1"
                body.setdefault("spec", {"finalizers": ["kubernetes"]})
                body["status"] = {"phase": "Active"}
                self._stamp(body, "namespaces", "")
                st.objects[("namespaces", "", name)] = body
                st.emit("ADDED", "namespaces", "", body)
                return self._send_json(st.namespace_create_status, body)
        return self._status(405, "MethodNotAllowed", method)

    def _namespace(self, method: str, ns: str) -> None:
        st = self.state
        del_body = self._json_body() if method == "DELETE" else None
        with st.lock:
            obj = st.objects.get(("namespaces", "", ns))
            if obj is None:
                return self._status(404, "NotFound", f'namespaces "{ns}" not found')
            if method == "GET":
                rem = st.delete_polls_before_gone.get(ns)
                if rem is not None and obj.get("metadata", {}).get("deletionTimestamp"):
                    if rem <= 1:
                        st.delete_polls_before_gone.pop(ns, None)
                        del st.objects[("namespaces", "", ns)]
                        return self._status(404, "NotFound", f'namespaces "{ns}" not found')
                    st.delete_polls_before_gone[ns] = rem - 1
                return self._send_json(200, obj)
            if method == "DELETE":
                pre_uid = None
                if isinstance(del_body, dict):
                    pre = del_body.get("preconditions")
                    if isinstance(pre, dict):
                        pre_uid = pre.get("uid")
                if st.requests:
                    st.requests[-1]["delete_preconditions_uid"] = pre_uid
                if pre_uid and pre_uid != obj.get("metadata", {}).get("uid"):
                    return self._status(409, "Conflict", f'Precondition failed: UID in precondition: {pre_uid}, UID in object meta: {obj.get("metadata", {}).get("uid")}')
                for key in [k for k in st.objects if k[1] == ns]:
                    gone = st.objects.pop(key)
                    st.emit("DELETED", key[0], ns, gone)
                out = copy.deepcopy(obj)
                out["metadata"]["deletionTimestamp"] = _now()
                out["status"] = {"phase": "Terminating"}
                if st.namespace_delete_hook is not None:
                    st.namespace_delete_hook(ns, obj)
                if ns in st.stuck_namespaces or ns in st.delete_polls_before_gone:
                    obj["metadata"]["deletionTimestamp"] = out["metadata"]["deletionTimestamp"]
                    obj["status"] = {"phase": "Terminating"}
                elif ns in st.replace_uid_on_delete:
                    st.replace_uid_on_delete.discard(ns)
                    replacement = {
                        "kind": "Namespace", "apiVersion": "v1",
                        "metadata": {"name": ns, "uid": str(uuid.uuid4()), "creationTimestamp": _now(),
                                     "resourceVersion": str(st.next_rv()), "labels": {}},
                        "spec": {"finalizers": ["kubernetes"]}, "status": {"phase": "Active"},
                    }
                    st.objects[("namespaces", "", ns)] = replacement
                else:
                    del st.objects[("namespaces", "", ns)]
                return self._send_json(st.delete_status_code, out)
        return self._status(405, "MethodNotAllowed", method)

    def _collection(self, method: str, plural: str, ns: str, q: dict) -> None:
        st = self.state
        kind = NAMESPACED[plural][0]
        if method == "POST":
            body = self._json_body()
            if not isinstance(body, dict) or not (body.get("metadata") or {}).get("name"):
                return self._status(400, "BadRequest", "metadata.name required")
            name = body["metadata"]["name"]
            with st.lock:
                if (plural, ns, name) in st.objects:
                    return self._status(409, "AlreadyExists", f'{plural} "{name}" already exists')
                body["kind"], body["apiVersion"] = kind, "v1"
                self._stamp(body, plural, ns)
                st.objects[(plural, ns, name)] = body
                st.emit("ADDED", plural, ns, body)
                return self._send_json(201, body)
        if method != "GET":
            return self._status(405, "MethodNotAllowed", method)
        sel = q.get("labelSelector")
        if q.get("watch") in ("true", "1"):
            return self._watch(plural, ns, sel, q.get("resourceVersion") or "", float(q.get("timeoutSeconds") or 30))
        with st.lock:
            items = [copy.deepcopy(o) for (p, n, _), o in sorted(st.objects.items())
                     if p == plural and n == ns and match_selector(o["metadata"].get("labels"), sel)]
            rv = str(st.rv)
        start = 0
        if q.get("continue"):
            try:
                tok = json.loads(base64.urlsafe_b64decode(q["continue"].encode()))
                start, rv = int(tok["start"]), str(tok["rv"])
            except (ValueError, KeyError, TypeError):
                return self._status(400, "BadRequest", "invalid continue token")
        limit = int(q.get("limit") or 0)
        page = items[start:start + limit] if limit > 0 else items[start:]
        meta: dict[str, Any] = {"resourceVersion": rv}
        if limit > 0 and (start + limit < len(items) or st.infinite_continue):
            meta["continue"] = base64.urlsafe_b64encode(json.dumps({"start": start + limit, "rv": rv}).encode()).decode()
            meta["remainingItemCount"] = max(0, len(items) - start - limit)
        return self._send_json(200, {"kind": kind + "List", "apiVersion": "v1", "metadata": meta, "items": page})

    def _watch(self, plural: str, ns: str, sel: str | None, rv: str, timeout: float) -> None:
        st = self.state
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Transfer-Encoding", "chunked")
        self.end_headers()

        def chunk(data: bytes) -> None:
            self.wfile.write(b"%x\r\n%s\r\n" % (len(data), data))
            self.wfile.flush()

        deadline = time.monotonic() + min(timeout, 60)
        try:
            with st.lock:
                if rv in ("", "0"):
                    pending = [{"type": "ADDED", "object": copy.deepcopy(o)} for (p, n, _), o in sorted(st.objects.items())
                               if p == plural and n == ns and match_selector(o["metadata"].get("labels"), sel)]
                    cursor = st.rv
                else:
                    cursor = int(rv)
                    pending = []
            while True:
                for ev in pending:
                    chunk(json.dumps(ev).encode() + b"\n")
                with st.lock:
                    pending = []
                    while not pending:
                        pending = [{"type": t, "object": o} for (erv, p, n, t, o) in st.events
                                   if erv > cursor and p == plural and n == ns and match_selector(o["metadata"].get("labels"), sel)]
                        if pending or st.closed:
                            break
                        left = deadline - time.monotonic()
                        if left <= 0:
                            break
                        st.lock.wait(min(left, 0.5))
                    if pending:
                        cursor = max(int(e["object"]["metadata"]["resourceVersion"]) for e in pending)
                        pending = [{"type": e["type"], "object": copy.deepcopy(e["object"])} for e in pending]
                if not pending:
                    break
            chunk(b"")
        except (BrokenPipeError, ConnectionResetError, ssl.SSLError, OSError):
            self.close_connection = True

    def _object(self, method: str, plural: str, ns: str, name: str, q: dict) -> None:
        st = self.state
        kind = NAMESPACED[plural][0]
        key = (plural, ns, name)
        del_body = self._json_body() if method == "DELETE" else None
        with st.lock:
            cur = st.objects.get(key)
            if method == "GET":
                if cur is None:
                    if st.malformed_404 is not None:
                        return self._send_json(404, st.malformed_404)
                    return self._status(404, "NotFound", f'{plural} "{name}" not found')
                return self._send_json(200, cur)
            if method == "DELETE":
                if cur is None:
                    return self._status(404, "NotFound", f'{plural} "{name}" not found')
                pre_uid = None
                if isinstance(del_body, dict):
                    pre = del_body.get("preconditions")
                    if isinstance(pre, dict):
                        pre_uid = pre.get("uid")
                if st.requests:
                    st.requests[-1]["delete_preconditions_uid"] = pre_uid
                if pre_uid and pre_uid != cur.get("metadata", {}).get("uid"):
                    return self._status(409, "Conflict", f'Precondition failed: UID {pre_uid} != {cur.get("metadata", {}).get("uid")}')
                del st.objects[key]
                cur["metadata"]["resourceVersion"] = str(st.next_rv())
                st.emit("DELETED", plural, ns, cur)
                if plural == "pods":
                    return self._send_json(200, cur)
                return self._send_json(200, {"kind": "Status", "apiVersion": "v1", "metadata": {}, "status": "Success",
                                             "details": {"name": name, "kind": plural, "uid": cur["metadata"]["uid"]}})
        if method == "PUT":
            body = self._json_body()
            if not isinstance(body, dict):
                return self._status(400, "BadRequest", "malformed body")
            with st.lock:
                cur = st.objects.get(key)
                if cur is None:
                    return self._status(404, "NotFound", f'{plural} "{name}" not found')
                want = (body.get("metadata") or {}).get("resourceVersion")
                if want and want != cur["metadata"]["resourceVersion"]:
                    return self._status(409, "Conflict", f'Operation cannot be fulfilled on {plural} "{name}": the object has been modified')
                body["kind"], body["apiVersion"] = kind, "v1"
                body.setdefault("metadata", {})["uid"] = cur["metadata"]["uid"]
                body["metadata"]["creationTimestamp"] = cur["metadata"]["creationTimestamp"]
                if "managedFields" in cur["metadata"]:
                    body["metadata"]["managedFields"] = cur["metadata"]["managedFields"]
                self._stamp(body, plural, ns)
                st.objects[key] = body
                st.emit("MODIFIED", plural, ns, body)
                return self._send_json(200, body)
        if method == "PATCH":
            return self._patch(plural, ns, name, q)
        return self._status(405, "MethodNotAllowed", method)

    def _patch(self, plural: str, ns: str, name: str, q: dict) -> None:
        st = self.state
        kind = NAMESPACED[plural][0]
        ctype = (self.headers.get("Content-Type") or "").split(";")[0].strip().lower()
        if ctype not in ("application/merge-patch+json", "application/strategic-merge-patch+json", "application/apply-patch+yaml"):
            return self._status(415, "UnsupportedMediaType", f"the body of the request was in an unknown format - accepted media types include: "
                                "application/merge-patch+json, application/strategic-merge-patch+json, application/apply-patch+yaml (got {ctype!r})")
        body = self._json_body()
        if body is _MALFORMED or not isinstance(body, dict):
            return self._status(400, "BadRequest", "mock only accepts JSON patch bodies")
        manager = q.get("fieldManager")
        apply = ctype == "application/apply-patch+yaml"
        if apply and not manager:
            return self._status(422, "Invalid", "PatchOptions.meta.k8s.io \"\" is invalid: fieldManager: Required value")
        with st.lock:
            cur = st.objects.get((plural, ns, name))
            created = cur is None
            if created and not apply:
                return self._status(404, "NotFound", f'{plural} "{name}" not found')
            base = cur or {"kind": kind, "apiVersion": "v1", "metadata": {"name": name}}
            merged = json_merge(base, body)
            merged["kind"], merged["apiVersion"] = kind, "v1"
            merged["metadata"]["name"] = name
            entries = [e for e in (base["metadata"].get("managedFields") or [])
                       if not (e.get("manager") == (manager or "unknown") and e.get("operation") == ("Apply" if apply else "Update"))]
            entries.append({"manager": manager or "unknown", "operation": "Apply" if apply else "Update", "apiVersion": "v1",
                            "time": _now(), "fieldsType": "FieldsV1", "fieldsV1": {"f:data": {}}})
            merged["metadata"]["managedFields"] = entries
            if cur is not None:
                merged["metadata"]["uid"] = cur["metadata"]["uid"]
            self._stamp(merged, plural, ns)
            st.objects[(plural, ns, name)] = merged
            st.emit("ADDED" if created else "MODIFIED", plural, ns, merged)
            return self._send_json(201 if created else 200, merged)

    def _token(self, ns: str, name: str) -> None:
        st = self.state
        body = self._json_body()
        with st.lock:
            if ("serviceaccounts", ns, name) not in st.objects:
                return self._status(404, "NotFound", f'serviceaccounts "{name}" not found')
            tok = "mock." + secrets.token_urlsafe(24)
            st.tokens[tok] = f"system:serviceaccount:{ns}:{name}"
        exp = (body or {}).get("spec", {}).get("expirationSeconds", 3600) if isinstance(body, dict) else 3600
        return self._send_json(201, {"kind": "TokenRequest", "apiVersion": "authentication.k8s.io/v1",
                                     "metadata": {"name": name, "namespace": ns, "creationTimestamp": None},
                                     "spec": {"audiences": ["https://kubernetes.default.svc"], "expirationSeconds": exp},
                                     "status": {"token": tok, "expirationTimestamp": _now()}})

    def _pod(self, ns: str, name: str) -> dict | None:
        with self.state.lock:
            return copy.deepcopy(self.state.objects.get(("pods", ns, name)))

    def _log(self, ns: str, name: str) -> None:
        pod = self._pod(ns, name)
        if pod is None:
            return self._status(404, "NotFound", f'pods "{name}" not found')
        argv: list[str] = []
        for c in (pod.get("spec") or {}).get("containers") or []:
            argv += list(c.get("command") or []) + list(c.get("args") or [])
        return self._send_text(200, "".join(m + "\n" for m in markers_in(argv)))

    def _exec(self, ns: str, name: str, qall: dict) -> None:
        pod = self._pod(ns, name)
        if pod is None:
            return self._status(404, "NotFound", f'pods "{name}" not found')
        if self.headers.get("Upgrade", "").lower() != "websocket":
            return self._status(400, "BadRequest", "Upgrade request required")
        offered = [p.strip() for p in self.headers.get("Sec-WebSocket-Protocol", "").split(",") if p.strip()]
        proto = next((p for p in ("v4.channel.k8s.io", "channel.k8s.io") if p in offered), None)
        if proto is None:
            return self._status(400, "BadRequest", f"unsupported subprotocols {offered}")
        key = self.headers.get("Sec-WebSocket-Key", "")
        accept = base64.b64encode(hashlib.sha1((key + WS_GUID).encode()).digest()).decode()
        self.send_response(101, "Switching Protocols")
        self.send_header("Upgrade", "websocket")
        self.send_header("Connection", "Upgrade")
        self.send_header("Sec-WebSocket-Accept", accept)
        self.send_header("Sec-WebSocket-Protocol", proto)
        self.end_headers()
        out = "".join(m + "\n" for m in markers_in(qall.get("command", [])))
        ch = bytes([self.state.exec_channel])
        frames = _ws_frame(0x2, ch + out.encode())
        if proto == "v4.channel.k8s.io":
            if self.state.exec_exit_code == 0:
                status_obj: dict[str, Any] = {"metadata": {}, "status": "Success"}
            else:
                status_obj = {
                    "metadata": {},
                    "status": "Failure",
                    "reason": "NonZeroExitCode",
                    "message": f"command terminated with non-zero exit code: {self.state.exec_exit_code}",
                    "details": {"causes": [{"reason": "ExitCode", "message": str(self.state.exec_exit_code)}]},
                }
            frames += _ws_frame(0x2, b"\x03" + json.dumps(status_obj).encode())
        frames += _ws_frame(0x8, (1000).to_bytes(2, "big"))
        try:
            self.wfile.write(frames)
            self.wfile.flush()
            self.connection.settimeout(2)
            self.rfile.read(2)  # client close frame (best effort)
        except (OSError, ssl.SSLError):
            pass
        self.close_connection = True


class _Halt(Exception):
    pass


_MALFORMED = object()


class _TLSServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, addr: tuple[str, int], handler: type, ctx: ssl.SSLContext) -> None:
        super().__init__(addr, handler)
        self.ctx = ctx

    def finish_request(self, request: socket.socket, client_address: Any) -> None:
        try:
            request.settimeout(30)
            tls = self.ctx.wrap_socket(request, server_side=True)
            tls.settimeout(None)
        except (ssl.SSLError, OSError):
            return
        try:
            self.RequestHandlerClass(tls, client_address, self)
        finally:
            try:
                tls.close()
            except OSError:
                pass

    def handle_error(self, request: Any, client_address: Any) -> None:  # quiet broken pipes
        pass


def make_pki(d: Path) -> dict[str, Path]:
    """CA + server (127.0.0.1/localhost) + admin client cert via the openssl CLI (EC P-256)."""
    d.mkdir(parents=True, exist_ok=True)
    os.chmod(d, 0o700)

    def sh(*args: str) -> None:
        subprocess.run(["openssl", *args], cwd=d, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    sh("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "2",
       "-subj", "/CN=rk-polyglot-mock-ca", "-addext", "basicConstraints=critical,CA:TRUE",
       "-addext", "keyUsage=critical,keyCertSign,cRLSign", "-addext", "subjectKeyIdentifier=hash",
       "-keyout", "ca.key", "-out", "ca.crt")
    common = "keyUsage=critical,digitalSignature,keyEncipherment\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid,issuer\n"
    (d / "server.ext").write_text("subjectAltName=IP:127.0.0.1,DNS:localhost\nextendedKeyUsage=serverAuth\n" + common)
    (d / "client.ext").write_text("extendedKeyUsage=clientAuth\n" + common)
    for name, subj, ext in (("server", "/CN=rk-polyglot-mock", "server.ext"),
                            ("admin", "/O=system:masters/CN=kubernetes-admin", "client.ext")):
        sh("req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-subj", subj,
           "-keyout", f"{name}.key", "-out", f"{name}.csr")
        sh("x509", "-req", "-in", f"{name}.csr", "-CA", "ca.crt", "-CAkey", "ca.key", "-CAcreateserial", "-days", "2",
           "-extfile", ext, "-out", f"{name}.crt")
    for p in d.iterdir():
        os.chmod(p, 0o600)
    return {k: d / f"{k}" for k in ("ca.crt", "server.crt", "server.key", "admin.crt", "admin.key")}


def kubeconfig_yaml(server_url: str, pki: Path) -> str:
    """Same quoted-scalar block layout rk-authn writes for admin.kubeconfig."""
    b64 = lambda name: base64.b64encode((pki / name).read_bytes()).decode()  # noqa: E731
    return (
        'apiVersion: v1\nkind: Config\ncurrent-context: "rk-polyglot-mock"\n'
        'clusters:\n- name: "rk-polyglot-mock"\n  cluster:\n'
        f'    server: "{server_url}"\n    certificate-authority-data: {b64("ca.crt")}\n'
        'contexts:\n- name: "rk-polyglot-mock"\n  context:\n    cluster: "rk-polyglot-mock"\n    user: "kubernetes-admin"\n'
        'users:\n- name: "kubernetes-admin"\n  user:\n'
        f'    client-certificate-data: {b64("admin.crt")}\n    client-key-data: {b64("admin.key")}\n'
        'preferences: {}\n'
    )


class MockServer:
    """Runs the mock in a background thread: ``with MockServer(dir) as m: m.kubeconfig``."""

    def __init__(self, work: Path, identity: str = "rustkube", rbac_enforced: bool = True, bind: str = "127.0.0.1:0",
                 pki_dir: Path | None = None) -> None:
        self.work = Path(work)
        self.pki = Path(pki_dir) if pki_dir else self.work / "pki"
        if not (self.pki / "server.crt").is_file():
            make_pki(self.pki)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(self.pki / "server.crt", self.pki / "server.key")
        ctx.load_verify_locations(self.pki / "ca.crt")
        ctx.verify_mode = ssl.CERT_OPTIONAL
        ctx.set_alpn_protocols(["http/1.1"])
        self.state = MockState(identity=identity, rbac_enforced=rbac_enforced)
        handler = type("BoundHandler", (Handler,), {"state": self.state})
        host, port = bind.rsplit(":", 1)
        self.httpd = _TLSServer((host, int(port)), handler, ctx)
        self.port = self.httpd.server_address[1]
        self.url = f"https://127.0.0.1:{self.port}"
        self.state.server_addr = f"127.0.0.1:{self.port}"
        self.kubeconfig = self.work / "mock.kubeconfig"
        self.kubeconfig.write_text(kubeconfig_yaml(self.url, self.pki))
        os.chmod(self.kubeconfig, 0o600)
        self.thread = threading.Thread(target=self.httpd.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True)

    def __enter__(self) -> "MockServer":
        self.thread.start()
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()

    def close(self) -> None:
        with self.state.lock:
            self.state.closed = True
            self.state.lock.notify_all()
        self.httpd.shutdown()
        self.httpd.server_close()

    def namespaces(self) -> list[str]:
        with self.state.lock:
            return sorted(n for (p, _, n) in self.state.objects if p == "namespaces")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="mock HTTPS kube-apiserver for client-libs-polyglot tests")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("serve")
    s.add_argument("--bind", default="127.0.0.1:0")
    s.add_argument("--pki-dir", required=True, type=Path)
    s.add_argument("--kubeconfig-out", required=True, type=Path)
    s.add_argument("--identity", choices=("rustkube", "control"), default="rustkube")
    s.add_argument("--no-rbac", action="store_true")
    a = ap.parse_args(argv)
    work = a.kubeconfig_out.parent
    work.mkdir(parents=True, exist_ok=True)
    srv = MockServer(work, identity=a.identity, rbac_enforced=not a.no_rbac, bind=a.bind, pki_dir=a.pki_dir)
    tmp = a.kubeconfig_out.with_suffix(".tmp")
    tmp.write_text(srv.kubeconfig.read_text())
    os.chmod(tmp, 0o600)
    os.replace(tmp, a.kubeconfig_out)
    stop = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    signal.signal(signal.SIGINT, lambda *_: stop.set())
    srv.thread.start()
    stop.wait()
    srv.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
