#!/usr/bin/env python3
"""Release gate for build-graph node `rk-apiserver-aggregation` (shipped-server
Definition of Done): the release `rustkube-server-single` binary, driven by
real upstream `kubectl v1.37.3` (pinned, sha256-verified through
`tools/kubectl-skew-harness`), serves the aggregation layer end to end.

  EC0 discovery: `apiregistration.k8s.io/v1` in `kubectl api-versions`,
      `apiservices` in `kubectl api-resources`, `kubectl get apiservices`
      lists the automanaged local APIServices `Available=True` / `Local`.
  EC1 `kube-system/extension-apiserver-authentication`: `client-ca-file` is
      the cluster CA (equal to the kubeconfig CA and verifying the API
      server's serving certificate), `requestheader-client-ca-file` is a
      separate valid PEM CA, and the requestheader keys are
      `X-Remote-User` / `X-Remote-Group` / `X-Remote-Extra-` / `X-Remote-Uid`
      with allowed names `["front-proxy-client"]`.
  EC2 a local HTTPS extension API server (this process; client certificates
      REQUIRED and verified against the published
      `requestheader-client-ca-file`; it listens on a non-loopback address,
      the aggregator never dials loopback) registered through a selectorless
      `Service` + hand-written `Endpoints` + `APIService`:
        * a wrong `caBundle` keeps it `Available=False`
          (`FailedDiscoveryCheck`); the right one flips `Available=True`
          (`Passed`) -- the serving certificate is verified against
          `caBundle`;
        * `wardle.example.com/v1alpha1` is merged into `/apis` and
          `kubectl api-resources`;
        * `kubectl get --raw` is proxied: the extension sees the
          `front-proxy-client` certificate and `X-Remote-User` /
          `X-Remote-Group` of the authenticated (or impersonated) caller;
          a spoofed inbound `X-Remote-User` never reaches it; an
          unauthorized caller is `Forbidden` before any proxying;
        * an `insecureSkipTLSVerify: true` APIService (no `caBundle`) is
          accepted but never dialed by the shipped server (no
          `--allow-insecure-apiservice-tls`): `Available=False`
          (`FailedDiscoveryCheck`) without a single TCP connection to the
          extension;
        * `wardle.example.com/v1alpha1` is merged into `/apis` and
          `kubectl api-resources`, and the extension's distinctive OpenAPI
          schema (`io.rustkube.gate.v1alpha1.Widget`) appears in
          `/openapi/v2` and `/openapi/v3`;
        * `kubectl get --raw` is proxied: the extension sees the
          `front-proxy-client` certificate and `X-Remote-User` /
          `X-Remote-Group` of the authenticated (or impersonated) caller;
          spoofed inbound `X-Remote-*` headers (any name) never reach it; an
          unauthorized caller is `Forbidden` before any proxying;
        * deleting the backing `Endpoints` flips `Available=False`
          (`EndpointsNotFound` / `MissingEndpoints`) and requests are
          `ServiceUnavailable`; recreating them flips it back; deleting the
          `APIService` removes the group from discovery and its schema from
          OpenAPI.
  EC3 SIGTERM (delivered to a still-running server) -> the server exits 0.

Scope: the extension API server is an in-process MOCK. The report says so
(`"mock_only": true`, `"counts_for_gate": false`): upstream
`sample-apiserver` and KEDA external-metrics registrations remain separate
live checks before build-graph node `rk-apiserver-aggregation` closes.

`--self-test` runs the helper unit tests (no server, no kubectl); every
check is an explicit `GateError` and nothing reads docstrings, so the gate
behaves identically under `python3 -O` and `python3 -OO`.
"""

from __future__ import annotations

import argparse
import base64
import contextlib
import http.client
import ipaddress
import json
import os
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
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
SKEW_DIR = REPO_ROOT / "tools" / "kubectl-skew-harness"

GATE = "apiserver-aggregation"
# argparse description: an explicit constant, `__doc__` is `None` under -OO.
DESCRIPTION = (
    "Release gate for build-graph node rk-apiserver-aggregation "
    "(shipped rustkube-server-single + kubectl v1.37.3, mock extension API server)."
)
# The live checks this mock-only gate does NOT replace.
PENDING_LIVE_CHECKS = (
    "upstream sample-apiserver (wardle.example.com) registered and proxied",
    "KEDA external.metrics.k8s.io APIService Available and serving",
)
KUBECTL_SLOT = "1.37"
KUBECTL_VERSION = "v1.37.3"
NODE_NAME = "rk-aggregation-node"

GROUP = "wardle.example.com"
VERSION = "v1alpha1"
APISERVICE = f"{VERSION}.{GROUP}"
NS = "wardle-agg"
SVC = "api"
SERVER_NAME = f"{SVC}.{NS}.svc"
FRONT_PROXY_CN = "front-proxy-client"
INSECURE_GROUP = "insecure.example.com"
INSECURE_APISERVICE = f"{VERSION}.{INSECURE_GROUP}"
# The mock extension's distinctive OpenAPI schema.
WIDGET_SCHEMA = "io.rustkube.gate.v1alpha1.Widget"
ADMIN_USER = "kubernetes-admin"

EXPECTED_REQUESTHEADER = {
    "requestheader-allowed-names": ["front-proxy-client"],
    "requestheader-username-headers": ["X-Remote-User"],
    "requestheader-group-headers": ["X-Remote-Group"],
    "requestheader-extra-headers-prefix": ["X-Remote-Extra-"],
    "requestheader-uid-headers": ["X-Remote-Uid"],
}
LOCAL_APISERVICES = ("v1.", "v1.apps", "v1.apiregistration.k8s.io", "v1.rbac.authorization.k8s.io")


class GateError(RuntimeError):
    """A failed gate check (never an `assert`: identical under -O)."""


class SignalInterrupt(BaseException):
    """Raised by the SIGTERM/SIGINT handler so `finally:` teardown runs."""

    def __init__(self, signum: int):
        self.signum = signum
        super().__init__(f"terminated by signal {signum}")


class SignalState:
    """SIGTERM/SIGINT policy of one gate run.

    Every signal is recorded (`pending`: the first one). It raises
    `SignalInterrupt` -- once -- only inside an `interruptible()` region (the
    gate checks), and never while a `deferred()` section runs inside it
    (launching and registering the server process): a signal there is
    raised as soon as the section ends. Everything outside `interruptible()`
    -- stopping, killing and reaping the server, removing the work
    directory, publishing the report -- is never interrupted; a signal
    received there is applied to the outcome (`exit_code`: `128 + signum`).
    """

    def __init__(self) -> None:
        self.pending: int | None = None
        self.raised = False
        self.interruptible_depth = 0
        self.deferred_depth = 0

    def handle(self, signum: int, _frame=None) -> None:
        if self.pending is None:
            self.pending = signum
        self._raise_if_due()

    def _raise_if_due(self) -> None:
        if (
            self.pending is not None
            and not self.raised
            and self.interruptible_depth > 0
            and self.deferred_depth == 0
        ):
            self.raised = True
            raise SignalInterrupt(self.pending)

    @contextlib.contextmanager
    def interruptible(self):
        self.interruptible_depth += 1
        try:
            self._raise_if_due()  # a signal received before entering
            yield
        finally:
            self.interruptible_depth -= 1

    @contextlib.contextmanager
    def deferred(self):
        self.deferred_depth += 1
        try:
            yield
        finally:
            self.deferred_depth -= 1
        self._raise_if_due()  # only on a normal exit

    def exit_code(self, rc: int) -> int:
        return rc if self.pending is None else 128 + self.pending


# The process-wide policy `main` installs.
SIGNALS = SignalState()


def install_signal_handlers(state: SignalState = SIGNALS) -> dict[int, object]:
    """Install SIGTERM/SIGINT handlers recording into `state` (see
    `SignalState`): `finally:` teardown always runs to completion, killing
    and reaping the server process group and removing the temp work
    directory."""
    prev: dict[int, object] = {}
    for sig in (signal.SIGTERM, signal.SIGINT):
        prev[sig] = signal.getsignal(sig)
        signal.signal(sig, state.handle)
    return prev


def restore_signal_handlers(prev: dict[int, object]) -> None:
    for sig, handler in prev.items():
        signal.signal(sig, handler)


def child_exited(proc: subprocess.Popen) -> bool:
    """Whether `proc` has exited, WITHOUT reaping it: while it is an
    unreaped zombie its pid -- the id of its process group -- stays
    reserved, so `killpg(proc.pid, ...)` can never hit a reused id."""
    if proc.returncode is not None:
        return True
    try:
        return os.waitid(os.P_PID, proc.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT) is not None
    except ChildProcessError:
        return proc.poll() is not None


def wait_child_exited(proc: subprocess.Popen, timeout: float) -> bool:
    deadline = time.monotonic() + timeout
    while not child_exited(proc):
        if time.monotonic() >= deadline:
            return False
        time.sleep(0.05)
    return True


def remove_work_dir(work: Path) -> None:
    """Remove `work` and verify it is gone; raises `OSError` on failure."""
    if work.exists():
        shutil.rmtree(work)
    if work.exists():
        raise OSError(f"work directory still exists after removal: {work}")


def check(cond: bool, msg: str) -> None:
    if not cond:
        raise GateError(msg)


def log(msg: str) -> None:
    print(f"[{GATE}] {msg}", file=sys.stderr, flush=True)


# ---------------------------------------------------------------------------
# Pure helpers (covered by --self-test)
# ---------------------------------------------------------------------------


def pem_certificates(pem: str) -> list[bytes]:
    """DER bodies of every `CERTIFICATE` block; `GateError` when `pem` holds
    anything else or no certificate at all."""
    out: list[bytes] = []
    rest = pem.strip()
    begin, end = "-----BEGIN CERTIFICATE-----", "-----END CERTIFICATE-----"
    while rest:
        check(rest.startswith(begin), f"not a PEM certificate block: {rest[:40]!r}")
        stop = rest.find(end)
        check(stop > 0, "unterminated PEM certificate block")
        block = rest[: stop + len(end)]
        try:
            out.append(ssl.PEM_cert_to_DER_cert(block + "\n"))
        except ValueError as e:  # pragma: no cover - defensive
            raise GateError(f"invalid PEM certificate: {e}") from e
        rest = rest[stop + len(end):].strip()
    check(bool(out), "no PEM certificate")
    return out


def json_list(value: str, key: str) -> list[str]:
    try:
        v = json.loads(value)
    except (TypeError, ValueError) as e:
        raise GateError(f"{key}: not a JSON list: {value!r}") from e
    check(isinstance(v, list) and all(isinstance(x, str) for x in v), f"{key}: not a JSON string list: {value!r}")
    return v


def available_condition(apiservice: dict) -> tuple[str, str, str]:
    """`(status, reason, message)` of the `Available` condition (empty when absent)."""
    for c in (apiservice.get("status") or {}).get("conditions") or []:
        if c.get("type") == "Available":
            return (c.get("status", ""), c.get("reason", ""), c.get("message", ""))
    return ("", "", "")


def dialable(ip: str) -> bool:
    """The aggregator's address policy: never unspecified / loopback /
    link-local / multicast / broadcast."""
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if isinstance(a, ipaddress.IPv6Address) and a.ipv4_mapped is not None:
        a = a.ipv4_mapped
    if a.is_unspecified or a.is_loopback or a.is_link_local or a.is_multicast:
        return False
    return not (isinstance(a, ipaddress.IPv4Address) and a == ipaddress.IPv4Address("255.255.255.255"))


def routable_local_ip() -> str | None:
    """A local non-loopback IPv4 address (UDP `connect` only selects the
    outgoing interface; nothing is sent)."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("192.0.2.1", 9))
            ip = s.getsockname()[0]
    except OSError:
        return None
    return ip if dialable(ip) else None


def server_command(server_bin: str, data_dir: str, port: int) -> list[str]:
    return [
        server_bin,
        "server",
        "--single-node",
        "--data-dir",
        data_dir,
        "--bind-addr",
        f"127.0.0.1:{port}",
        "--no-metrics",
        "--node-name",
        NODE_NAME,
        "--fake-runtime",
        "--no-proxy",
        "--no-local-csi",
        "--ephemeral",
    ]


def apiservice_manifest(ca_bundle_pem: str) -> dict:
    return {
        "apiVersion": "apiregistration.k8s.io/v1",
        "kind": "APIService",
        "metadata": {"name": APISERVICE},
        "spec": {
            "group": GROUP,
            "version": VERSION,
            "service": {"namespace": NS, "name": SVC, "port": 443},
            "caBundle": base64.b64encode(ca_bundle_pem.encode()).decode(),
            "groupPriorityMinimum": 1000,
            "versionPriority": 15,
        },
    }


def insecure_apiservice_manifest() -> dict:
    """An `insecureSkipTLSVerify: true` APIService without `caBundle`
    (valid upstream; the shipped server must never dial it)."""
    return {
        "apiVersion": "apiregistration.k8s.io/v1",
        "kind": "APIService",
        "metadata": {"name": INSECURE_APISERVICE},
        "spec": {
            "group": INSECURE_GROUP,
            "version": VERSION,
            "service": {"namespace": NS, "name": SVC, "port": 443},
            "insecureSkipTLSVerify": True,
            "groupPriorityMinimum": 1000,
            "versionPriority": 15,
        },
    }


def openapi_v2_document() -> dict:
    """The mock's `/openapi/v2`: one path under the group-version and the
    distinctive `WIDGET_SCHEMA` definition."""
    return {
        "swagger": "2.0",
        "info": {"title": "wardle-mock", "version": VERSION},
        "paths": {
            f"/apis/{GROUP}/{VERSION}/namespaces/{{namespace}}/flunders": {
                "get": {
                    "operationId": "listWardleFlunders",
                    "responses": {"200": {"description": "OK", "schema": {"$ref": f"#/definitions/{WIDGET_SCHEMA}"}}},
                },
            },
        },
        "definitions": {
            WIDGET_SCHEMA: {
                "type": "object",
                "description": "rustkube aggregation gate marker schema",
                "properties": {"gateMarker": {"type": "string"}},
            },
        },
    }


def openapi_v3_document() -> dict:
    """The mock's `/openapi/v3/apis/<group>/<version>` document."""
    return {
        "openapi": "3.0.0",
        "info": {"title": "wardle-mock", "version": VERSION},
        "paths": {
            f"/apis/{GROUP}/{VERSION}/namespaces/{{namespace}}/flunders": {
                "get": {
                    "operationId": "listWardleFlunders",
                    "responses": {"200": {"description": "OK", "content": {"application/json": {
                        "schema": {"$ref": f"#/components/schemas/{WIDGET_SCHEMA}"}}}}},
                },
            },
        },
        "components": {"schemas": {
            WIDGET_SCHEMA: {
                "type": "object",
                "description": "rustkube aggregation gate marker schema",
                "properties": {"gateMarker": {"type": "string"}},
            },
        }},
    }


OPENAPI_V3_PATH = f"/openapi/v3/apis/{GROUP}/{VERSION}"


def openapi_v3_index() -> dict:
    return {"paths": {f"apis/{GROUP}/{VERSION}": {"serverRelativeURL": OPENAPI_V3_PATH}}}


def v2_has_widget(doc: dict) -> bool:
    return WIDGET_SCHEMA in ((doc or {}).get("definitions") or {})


def v3_has_widget(doc: dict) -> bool:
    return WIDGET_SCHEMA in (((doc or {}).get("components") or {}).get("schemas") or {})


def openapi_widget_check(
    fetch,
    *,
    want: bool,
    v3_url: str | None = None,
) -> tuple[bool, dict]:
    """Check `WIDGET_SCHEMA` presence (`want=True`) or complete removal
    (`want=False`) across `/openapi/v2`, `/openapi/v3` index, and the direct
    group-version v3 document URL.

    `fetch(path)` returns `(http_status, body_bytes)`. When `want=True`
    succeeds, the state dict includes `"v3_url"` (the `serverRelativeURL`
    advertised by `/openapi/v3`). When `want=False`, `v3_url` MUST be the
    previously advertised document URL and is queried directly even after
    the index entry disappears: it MUST return HTTP 404.
    """
    v2_status, v2_raw = fetch("/openapi/v2")
    check(v2_status == 200, f"GET /openapi/v2 returned {v2_status}")
    v2 = json.loads(v2_raw)
    idx_status, idx_raw = fetch("/openapi/v3")
    check(idx_status == 200, f"GET /openapi/v3 returned {idx_status}")
    index = json.loads(idx_raw).get("paths") or {}
    key = f"apis/{GROUP}/{VERSION}"
    entry = index.get(key)
    advertised = entry.get("serverRelativeURL") if isinstance(entry, dict) else None
    in_index = isinstance(advertised, str) and bool(advertised)

    if want:
        doc_status = None
        in_v3 = False
        if in_index:
            check(
                advertised.split("?", 1)[0] == OPENAPI_V3_PATH,
                f"unexpected /openapi/v3 serverRelativeURL for {key}: {advertised!r}",
            )
            doc_status, doc_raw = fetch(advertised)
            in_v3 = doc_status == 200 and v3_has_widget(json.loads(doc_raw))
        state = {
            "v2": v2_has_widget(v2),
            "v3_index": in_index,
            "v3": in_v3,
            "v3_status": doc_status,
            "v3_url": advertised,
        }
        ok = state["v2"] and state["v3_index"] and state["v3"]
        return (ok, state)

    check(
        isinstance(v3_url, str) and bool(v3_url),
        "previously advertised v3 document URL is required for deletion check",
    )
    urls = [v3_url]
    bare = v3_url.split("?", 1)[0]
    if bare != v3_url:
        urls.append(bare)
    doc_statuses: dict[str, int] = {}
    for u in urls:
        st, _ = fetch(u)
        doc_statuses[u] = st
    v3_removed = all(st == 404 for st in doc_statuses.values())
    state = {
        "v2": v2_has_widget(v2),
        "v3_index": key in index,
        "v3_statuses": doc_statuses,
        "v3_removed": v3_removed,
    }
    ok = (not state["v2"]) and (not state["v3_index"]) and v3_removed
    return (ok, state)


def shutdown_verdict(rc: int | None, signalled: bool) -> None:
    """EC3: the server must still be running when SIGTERM is sent (an
    already-exited server proves nothing) and then exit 0."""
    check(rc is not None, "server process was never started")
    check(signalled, f"server had already exited (rc={rc}) before SIGTERM was sent")
    check(rc == 0, f"server exited {rc} on SIGTERM")


def gate_report(results: list[str]) -> dict:
    """The JSON summary: honest about the mock-only scope."""
    return {
        "gate": GATE,
        "kubectl": KUBECTL_VERSION,
        "passed": list(results),
        "mock_only": True,
        "counts_for_gate": False,
        "pending_live_checks": list(PENDING_LIVE_CHECKS),
        "note": (
            "the extension API server is an in-process mock; build-graph node "
            "rk-apiserver-aggregation closes only after the pending live checks pass"
        ),
    }


def endpoints_manifest(ip: str, port: int) -> dict:
    return {
        "apiVersion": "v1",
        "kind": "Endpoints",
        "metadata": {"name": SVC, "namespace": NS},
        "subsets": [{"addresses": [{"ip": ip}], "ports": [{"name": "https", "port": port}]}],
    }


def service_manifest(port: int) -> dict:
    return {
        "apiVersion": "v1",
        "kind": "Service",
        "metadata": {"name": SVC, "namespace": NS},
        "spec": {"ports": [{"name": "https", "port": 443, "targetPort": port}]},
    }


def peer_common_name(peercert: dict | None) -> str:
    for rdn in (peercert or {}).get("subject", ()):
        for k, v in rdn:
            if k == "commonName":
                return v
    return ""


# ---------------------------------------------------------------------------
# Certificates (openssl CLI) and the mock extension API server
# ---------------------------------------------------------------------------


def openssl(*args: str, cwd: Path) -> None:
    r = subprocess.run(["openssl", *args], cwd=cwd, capture_output=True, text=True, timeout=60)
    check(r.returncode == 0, f"openssl {' '.join(args[:2])} failed: {r.stderr.strip()}")


def make_ca(d: Path, name: str) -> tuple[Path, Path]:
    key, crt = d / f"{name}.key", d / f"{name}.crt"
    openssl(
        "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
        "-keyout", str(key), "-out", str(crt), "-days", "2", "-subj", f"/CN={name}",
        "-addext", "basicConstraints=critical,CA:TRUE",
        "-addext", "keyUsage=critical,keyCertSign,cRLSign",
        cwd=d,
    )
    return crt, key


def make_leaf(d: Path, name: str, ca: tuple[Path, Path], *, server_dns: str | None, client: bool) -> tuple[Path, Path]:
    key, csr, crt, ext = d / f"{name}.key", d / f"{name}.csr", d / f"{name}.crt", d / f"{name}.ext"
    openssl(
        "req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
        "-keyout", str(key), "-out", str(csr), "-subj", f"/CN={name}",
        cwd=d,
    )
    lines = ["basicConstraints=critical,CA:FALSE", "keyUsage=critical,digitalSignature"]
    lines.append("extendedKeyUsage=" + ("clientAuth" if client else "serverAuth"))
    if server_dns:
        lines.append(f"subjectAltName=DNS:{server_dns}")
    ext.write_text("\n".join(lines) + "\n")
    openssl(
        "x509", "-req", "-in", str(csr), "-CA", str(ca[0]), "-CAkey", str(ca[1]), "-CAcreateserial",
        "-out", str(crt), "-days", "2", "-extfile", str(ext),
        cwd=d,
    )
    return crt, key


class MockExtension:
    """A minimal HTTPS extension API server serving `wardle.example.com/v1alpha1`
    `flunders`, requiring client certificates signed by `client_ca_pem`."""

    def __init__(
        self,
        host: str,
        cert: Path,
        key: Path,
        client_ca_pem: str,
        *,
        handshake_timeout: float = 5.0,
        request_timeout: float = 10.0,
    ):
        self.seen: list[dict] = []
        self.accepted = 0
        self.lock = threading.Lock()
        self.handshake_timeout = handshake_timeout
        self.request_timeout = request_timeout
        outer = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *_a) -> None:  # quiet
                return

            def _reply(self, code: int, body: dict) -> None:
                raw = json.dumps(body).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self) -> None:  # noqa: N802
                path = self.path.split("?", 1)[0]
                with outer.lock:
                    outer.seen.append({
                        "path": path,
                        "client_cn": peer_common_name(self.connection.getpeercert()),
                        "user": self.headers.get_all("X-Remote-User") or [],
                        "groups": self.headers.get_all("X-Remote-Group") or [],
                        "remote_headers": sorted({k.lower() for k in self.headers.keys()
                                                  if k.lower().startswith("x-remote-")}),
                    })
                if path == "/openapi/v2":
                    self._reply(200, openapi_v2_document())
                elif path == "/openapi/v3":
                    self._reply(200, openapi_v3_index())
                elif path == OPENAPI_V3_PATH:
                    self._reply(200, openapi_v3_document())
                elif path == f"/apis/{GROUP}/{VERSION}":
                    self._reply(200, {
                        "kind": "APIResourceList",
                        "apiVersion": "v1",
                        "groupVersion": f"{GROUP}/{VERSION}",
                        "resources": [{
                            "name": "flunders", "singularName": "flunder", "namespaced": True,
                            "kind": "Flunder", "verbs": ["get", "list"],
                        }],
                    })
                elif path.endswith("/flunders"):
                    self._reply(200, {
                        "kind": "FlunderList",
                        "apiVersion": f"{GROUP}/{VERSION}",
                        "metadata": {},
                        "items": [{"metadata": {"name": "served-by-extension"}}],
                    })
                else:
                    self._reply(404, {"kind": "Status", "apiVersion": "v1", "status": "Failure", "code": 404})

        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(str(cert), str(key))
        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.load_verify_locations(cadata=client_ca_pem)
        ctx.set_alpn_protocols(["http/1.1"])
        class CountingServer(ThreadingHTTPServer):
            daemon_threads = True
            block_on_close = False

            def get_request(self):  # every TCP connection, plain TCP (no inline TLS)
                conn, addr = super().get_request()
                with outer.lock:
                    outer.accepted += 1
                return conn, addr

            def process_request_thread(self, request, client_address) -> None:
                # Perform the TLS handshake inside the per-connection worker
                # with a finite timeout so a stalled handshake never blocks
                # the accept loop or `httpd.shutdown()`.
                tls_sock = None
                try:
                    request.settimeout(outer.handshake_timeout)
                    tls_sock = ctx.wrap_socket(request, server_side=True)
                    tls_sock.settimeout(outer.request_timeout)
                    self.finish_request(tls_sock, client_address)
                except (ssl.SSLError, TimeoutError, OSError):
                    return
                except Exception:
                    self.handle_error(tls_sock if tls_sock is not None else request, client_address)
                finally:
                    self.shutdown_request(tls_sock if tls_sock is not None else request)

        self.httpd = CountingServer((host, 0), Handler)
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(
            target=self.httpd.serve_forever,
            kwargs={"poll_interval": 0.1},
            daemon=True,
        )
        self.thread.start()

    def connections(self) -> int:
        with self.lock:
            return self.accepted

    def requests_for(self, suffix: str) -> list[dict]:
        with self.lock:
            return [s for s in self.seen if s["path"].endswith(suffix)]

    def close(self) -> None:
        try:
            self.httpd.shutdown()
        finally:
            self.httpd.server_close()
            self.thread.join(timeout=5.0)


# ---------------------------------------------------------------------------
# Live gate
# ---------------------------------------------------------------------------


class Gate:
    def __init__(self, server_bin: str, kubectl: str, work: Path):
        self.server_bin = server_bin
        self.kubectl_bin = kubectl
        self.work = work
        self.kubeconfig = work / "data" / "admin.kubeconfig"
        self.proc: subprocess.Popen | None = None
        self.log_path = work / "server.log"
        self.mock: MockExtension | None = None
        self.logf = None
        self.results: list[str] = []

    # -- plumbing -----------------------------------------------------------

    def kubectl(self, *args: str, stdin: str | None = None, timeout: float = 60) -> subprocess.CompletedProcess:
        return subprocess.run(
            [self.kubectl_bin, f"--kubeconfig={self.kubeconfig}", "--request-timeout=20s", *args],
            input=stdin, capture_output=True, text=True, timeout=timeout,
        )

    def kubectl_ok(self, *args: str, stdin: str | None = None) -> str:
        r = self.kubectl(*args, stdin=stdin)
        check(r.returncode == 0, f"kubectl {' '.join(args)} failed (rc={r.returncode}): {r.stderr.strip()}")
        return r.stdout

    def kubectl_json(self, *args: str) -> dict:
        return json.loads(self.kubectl_ok(*args, "-o", "json"))

    def apply(self, obj: dict) -> None:
        self.kubectl_ok("apply", "-f", "-", stdin=json.dumps(obj))

    def passed(self, name: str) -> None:
        self.results.append(name)
        log(f"PASS {name}")

    def wait(self, what: str, fn, timeout: float = 60.0, interval: float = 0.5):
        deadline = time.monotonic() + timeout
        last = None
        while True:
            last = fn()
            if last[0]:
                return last[1]
            if time.monotonic() > deadline:
                raise GateError(f"timed out after {timeout:.0f}s waiting for {what}: {last[1]!r}")
            time.sleep(interval)

    def start_server(self) -> None:
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        data = self.work / "data"
        cmd = server_command(self.server_bin, str(data), port)
        log(f"starting {' '.join(cmd)}")
        # Launch and registration are never split by a signal: a child that
        # exists is always in `self.proc` for teardown to kill and reap.
        with SIGNALS.deferred():
            self.logf = open(self.log_path, "wb")  # noqa: SIM115
            self.proc = subprocess.Popen(cmd, stdout=self.logf, stderr=subprocess.STDOUT, start_new_session=True)

        def ready():
            if self.proc.poll() is not None:
                raise GateError(f"server exited early (rc={self.proc.returncode}); log:\n{self.tail_log()}")
            if not self.kubeconfig.exists():
                return (False, "no kubeconfig yet")
            try:
                r = self.kubectl("get", "--raw", "/readyz", timeout=30)
            except subprocess.TimeoutExpired:
                return (False, "kubectl get --raw /readyz timed out")
            return (r.returncode == 0 and r.stdout.strip() == "ok", r.stdout.strip() or r.stderr.strip())

        self.wait("/readyz", ready, timeout=120)

    def tail_log(self) -> str:
        try:
            return "\n".join(self.log_path.read_text(errors="replace").splitlines()[-40:])
        except OSError:
            return ""

    def stop_server(self) -> tuple[int | None, bool]:
        """SIGTERM a running server: `(returncode, signalled)`. `signalled`
        is `False` when the process had already exited (or never started):
        no SIGTERM was delivered, so its exit code proves nothing about
        graceful shutdown.

        Never interrupted by a SIGTERM/SIGINT to this process (recorded,
        applied to the exit code): the group is signalled (SIGTERM, SIGKILL
        after 60s, then a SIGKILL sweep of any straggler) while the leader
        is still unreaped, and `self.proc` is cleared only once it is
        reaped -- a failure leaves it set, never an untracked child."""
        signalled = False
        rc = None
        with SIGNALS.deferred():
            proc = self.proc
            if proc is not None:
                if not child_exited(proc):
                    try:
                        os.killpg(proc.pid, signal.SIGTERM)
                        signalled = True
                    except ProcessLookupError:
                        signalled = False
                    if not wait_child_exited(proc, 60):
                        with contextlib.suppress(ProcessLookupError):
                            os.killpg(proc.pid, signal.SIGKILL)
                        if not wait_child_exited(proc, 10):
                            raise GateError(f"server pid {proc.pid} survived SIGKILL")
                if proc.returncode is None:
                    # Exited, not reaped: its pid still names the group.
                    with contextlib.suppress(ProcessLookupError, PermissionError):
                        os.killpg(proc.pid, signal.SIGKILL)
                proc.wait(timeout=10)
                rc = proc.returncode
                self.proc = None
            if self.logf is not None:
                self.logf.close()
                self.logf = None
        return rc, signalled

    def apiservice(self, name: str) -> dict:
        return self.kubectl_json("get", "apiservice", name)

    def wait_available(self, name: str, want: str, timeout: float = 60.0) -> tuple[str, str, str]:
        def probe():
            r = self.kubectl("get", "apiservice", name, "-o", "json")
            if r.returncode != 0:
                return (False, r.stderr.strip())
            cond = available_condition(json.loads(r.stdout))
            return (cond[0] == want, cond)

        return self.wait(f"APIService {name} Available={want}", probe, timeout=timeout)

    def admin_https_get(self, path: str, headers: dict[str, str]) -> tuple[int, bytes]:
        """A direct HTTPS request to the server with the admin client
        certificate (kubectl cannot send arbitrary headers)."""
        cfg = json.loads(self.kubectl_ok("config", "view", "--raw", "-o", "json"))
        cluster = cfg["clusters"][0]["cluster"]
        user = cfg["users"][0]["user"]
        d = Path(tempfile.mkdtemp(dir=self.work))
        crt, key = d / "admin.crt", d / "admin.key"
        crt.write_bytes(base64.b64decode(user["client-certificate-data"]))
        key.write_bytes(base64.b64decode(user["client-key-data"]))
        key.chmod(0o600)
        ctx = ssl.create_default_context(cadata=base64.b64decode(cluster["certificate-authority-data"]).decode())
        ctx.check_hostname = False
        ctx.load_cert_chain(str(crt), str(key))
        hostport = cluster["server"].removeprefix("https://")
        host, port = hostport.rsplit(":", 1)
        conn = http.client.HTTPSConnection(host.strip("[]"), int(port), context=ctx, timeout=20)
        try:
            conn.request("GET", path, headers={"Accept": "application/json", **headers})
            resp = conn.getresponse()
            return resp.status, resp.read()
        finally:
            conn.close()
            remove_work_dir(d)

    # -- checks -------------------------------------------------------------

    def ec0_discovery(self) -> None:
        versions = self.kubectl_ok("api-versions").split()
        check("apiregistration.k8s.io/v1" in versions, f"apiregistration.k8s.io/v1 not in api-versions: {versions}")
        res = self.kubectl_ok("api-resources", "--api-group=apiregistration.k8s.io", "-o", "name").split()
        check("apiservices.apiregistration.k8s.io" in res, f"apiservices not in api-resources: {res}")
        table = self.kubectl_ok("get", "apiservices")
        check("v1.apps" in table and "Local" in table, f"`kubectl get apiservices` table: {table}")
        items = {i["metadata"]["name"]: i for i in self.kubectl_json("get", "apiservices")["items"]}
        for name in LOCAL_APISERVICES:
            check(name in items, f"local APIService {name} not registered: {sorted(items)}")
            st, reason, _ = available_condition(items[name])
            check((st, reason) == ("True", "Local"), f"{name}: Available={st} reason={reason}")
            check(
                (items[name]["metadata"].get("labels") or {}).get("kube-aggregator.kubernetes.io/automanaged") == "onstart",
                f"{name}: not automanaged onstart",
            )
        self.passed(f"EC0 discovery: apiregistration.k8s.io/v1 + {len(items)} local APIServices Available=True")

    def ec1_extension_auth(self) -> str:
        cm = self.kubectl_json("get", "configmap", "-n", "kube-system", "extension-apiserver-authentication")
        data = cm.get("data") or {}
        cfg = json.loads(self.kubectl_ok("config", "view", "--raw", "-o", "json"))
        cluster = cfg["clusters"][0]["cluster"]
        kc_ca = base64.b64decode(cluster["certificate-authority-data"]).decode()
        client_ca = data.get("client-ca-file", "")
        check(pem_certificates(client_ca) == pem_certificates(kc_ca), "client-ca-file is not the cluster CA")
        # The published client CA verifies the API server's serving certificate.
        hostport = cluster["server"].removeprefix("https://")
        host, port = hostport.rsplit(":", 1)
        ctx = ssl.create_default_context(cadata=client_ca)
        ctx.check_hostname = False
        with socket.create_connection((host.strip("[]"), int(port)), timeout=10) as raw:
            with ctx.wrap_socket(raw, server_hostname="localhost") as tls:
                check(tls.version() is not None, "TLS handshake against client-ca-file failed")
        rh_ca = data.get("requestheader-client-ca-file", "")
        rh_ders = pem_certificates(rh_ca)
        check(rh_ders != pem_certificates(kc_ca), "requestheader-client-ca-file must be a separate front-proxy CA")
        for key, want in EXPECTED_REQUESTHEADER.items():
            check(key in data, f"{key} missing from extension-apiserver-authentication")
            got = json_list(data[key], key)
            check(got == want, f"{key}: {got} != {want}")
        self.passed("EC1 extension-apiserver-authentication: client-ca-file = cluster CA, separate front-proxy CA, X-Remote-* keys")
        return rh_ca

    def ec2_remote(self, front_proxy_ca: str) -> None:
        ip = routable_local_ip()
        check(ip is not None, "no non-loopback local IPv4 address: the aggregator never dials loopback")
        certs = self.work / "certs"
        certs.mkdir()
        ext_ca = make_ca(certs, "wardle-agg-ca")
        wrong_ca = make_ca(certs, "wrong-ca")
        srv = make_leaf(certs, "wardle-serving", ext_ca, server_dns=SERVER_NAME, client=False)
        self.mock = MockExtension(ip, srv[0], srv[1], front_proxy_ca)
        port = self.mock.port
        log(f"mock extension API server on https://{ip}:{port} ({SERVER_NAME})")

        self.apply({"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": NS}})
        self.apply(service_manifest(port))
        # The mock listens on this host's address: a host-network style
        # endpoint with no targetRef (the classic registration). The
        # aggregator dials such endpoints like upstream kube-aggregator; only
        # loopback / link-local / unspecified / multicast are never dialed.
        self.apply(endpoints_manifest(ip, port))

        # insecureSkipTLSVerify without caBundle: accepted, never dialed.
        self.apply(insecure_apiservice_manifest())
        st, reason, msg = self.wait_available(INSECURE_APISERVICE, "False")
        check(reason == "FailedDiscoveryCheck", f"insecureSkipTLSVerify: reason={reason} ({msg})")
        check("insecureSkipTLSVerify" in msg, f"insecureSkipTLSVerify: unexplained refusal: {msg}")
        time.sleep(2.0)
        r = self.kubectl("get", "--raw", f"/apis/{INSECURE_GROUP}/{VERSION}/namespaces/default/flunders")
        check(r.returncode != 0 and "ServiceUnavailable" in r.stderr, f"insecure APIService proxied: rc={r.returncode} {r.stderr.strip()}")
        check(self.mock.connections() == 0, f"insecureSkipTLSVerify APIService was dialed ({self.mock.connections()} connections)")
        self.kubectl_ok("delete", "apiservice", INSECURE_APISERVICE)
        self.passed("EC2-insecure insecureSkipTLSVerify APIService accepted, Available=False, never dialed (0 TCP connections)")

        # A caBundle that does not sign the serving certificate: never Available.
        self.apply(apiservice_manifest(wrong_ca[0].read_text()))
        st, reason, msg = self.wait_available(APISERVICE, "False")
        check(reason == "FailedDiscoveryCheck", f"wrong caBundle: reason={reason} ({msg})")
        time.sleep(2.0)
        st, reason, msg = available_condition(self.apiservice(APISERVICE))
        check(st == "False", f"wrong caBundle flipped Available={st} ({reason}: {msg})")
        flunders_before = len(self.mock.requests_for("/flunders"))

        self.apply(apiservice_manifest(ext_ca[0].read_text()))
        st, reason, _ = self.wait_available(APISERVICE, "True")
        check(reason == "Passed", f"Available=True reason={reason}")
        table = self.kubectl_ok("get", "apiservice", APISERVICE)
        check(f"{NS}/{SVC}" in table and "True" in table, f"`kubectl get apiservice` table: {table}")
        self.passed("EC2a caBundle verified: wrong CA -> FailedDiscoveryCheck, right CA -> Available=True (Passed)")

        def merged():
            groups = [g["name"] for g in json.loads(self.kubectl_ok("get", "--raw", "/apis")).get("groups", [])]
            return (GROUP in groups, groups)

        self.wait(f"{GROUP} in /apis", merged, timeout=30)
        res = self.kubectl_ok("api-resources", f"--api-group={GROUP}", "-o", "name").split()
        check(f"flunders.{GROUP}" in res, f"flunders not in api-resources: {res}")
        self.passed(f"EC2b {GROUP}/{VERSION} merged into /apis and kubectl api-resources")

        openapi_state = self.wait(
            f"{WIDGET_SCHEMA} in /openapi/v2 and /openapi/v3",
            lambda: self.openapi_widget(True),
            timeout=60,
        )
        advertised_v3_url = openapi_state["v3_url"]
        check(
            isinstance(advertised_v3_url, str) and bool(advertised_v3_url),
            f"missing advertised v3 URL: {openapi_state}",
        )
        self.passed(
            f"EC2b-openapi extension schema {WIDGET_SCHEMA} served in /openapi/v2 and {advertised_v3_url}"
        )

        raw_path = f"/apis/{GROUP}/{VERSION}/namespaces/default/flunders"
        out = json.loads(self.kubectl_ok("get", "--raw", raw_path))
        check(out.get("kind") == "FlunderList", f"proxied response: {out}")
        check(out["items"][0]["metadata"]["name"] == "served-by-extension", f"proxied items: {out}")
        hits = self.mock.requests_for("/flunders")
        check(len(hits) == flunders_before + 1, f"extension saw {len(hits) - flunders_before} flunder requests")
        hit = hits[-1]
        check(hit["client_cn"] == FRONT_PROXY_CN, f"client cert CN {hit['client_cn']!r}")
        check(hit["user"] == [ADMIN_USER], f"X-Remote-User {hit['user']}")
        check("system:masters" in hit["groups"], f"X-Remote-Group {hit['groups']}")
        check("system:authenticated" in hit["groups"], f"X-Remote-Group {hit['groups']}")

        # Spoofed inbound identity headers (any X-Remote-* name) never reach
        # the extension.
        code, body = self.admin_https_get(raw_path, {
            "X-Remote-User": "spoofed", "X-Remote-Group": "spoofers",
            "X-Remote-Review-Marker": "spoofed", "X-Remote-Extra-Scopes": "spoofed",
        })
        check(code == 200, f"direct proxied GET: {code} {body[:200]!r}")
        hit = self.mock.requests_for("/flunders")[-1]
        check(hit["user"] == [ADMIN_USER] and "spoofers" not in hit["groups"], f"spoofed headers forwarded: {hit}")
        spoofed = {"x-remote-review-marker", "x-remote-extra-scopes"} & set(hit["remote_headers"])
        check(not spoofed, f"spoofed X-Remote-* headers crossed the trust boundary: {sorted(spoofed)}")
        unexpected = [
            h for h in hit["remote_headers"]
            if h not in {"x-remote-user", "x-remote-group"}
            and not h.startswith("x-remote-extra-authentication.")
        ]
        check(not unexpected, f"unexpected X-Remote-* headers crossed the trust boundary: {unexpected}")

        # Impersonated caller: authorized by RBAC, stamped as itself.
        self.apply({
            "apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRole",
            "metadata": {"name": "wardle-agg-flunder-reader"},
            "rules": [{"apiGroups": [GROUP], "resources": ["flunders"], "verbs": ["get", "list"]}],
        })
        self.apply({
            "apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRoleBinding",
            "metadata": {"name": "wardle-agg-flunder-reader"},
            "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "wardle-agg-flunder-reader"},
            "subjects": [{"apiGroup": "rbac.authorization.k8s.io", "kind": "User", "name": "jane"}],
        })

        def as_jane():
            r = self.kubectl("get", "--raw", raw_path, "--as=jane", "--as-group=wardle-readers")
            return (r.returncode == 0, r.stderr.strip())

        self.wait("RBAC grant for jane", as_jane, timeout=30)
        hit = self.mock.requests_for("/flunders")[-1]
        check(hit["user"] == ["jane"], f"impersonated X-Remote-User {hit['user']}")
        check("wardle-readers" in hit["groups"] and "system:masters" not in hit["groups"], f"impersonated groups {hit['groups']}")
        before = len(self.mock.requests_for("/flunders"))
        r = self.kubectl("get", "--raw", raw_path, "--as=mallory")
        check(r.returncode != 0 and "Forbidden" in r.stderr, f"unauthorized caller: rc={r.returncode} {r.stderr.strip()}")
        check(len(self.mock.requests_for("/flunders")) == before, "a Forbidden request reached the extension")
        self.passed("EC2c kubectl get --raw proxied over mTLS: CN=front-proxy-client, X-Remote-User/Group of the caller, spoofing stripped, Forbidden never proxied")

        # Backing endpoints disappear -> Available=False, requests 503.
        self.kubectl_ok("delete", "endpoints", "-n", NS, SVC)
        st, reason, msg = self.wait_available(APISERVICE, "False")
        check(reason in ("EndpointsNotFound", "MissingEndpoints"), f"after endpoints delete: reason={reason} ({msg})")
        r = self.kubectl("get", "--raw", raw_path)
        check(r.returncode != 0 and "ServiceUnavailable" in r.stderr, f"unavailable proxy: rc={r.returncode} {r.stderr.strip()}")
        self.apply(endpoints_manifest(ip, port))
        self.wait_available(APISERVICE, "True")
        self.passed(f"EC2d endpoints deleted -> Available=False ({reason}) + ServiceUnavailable; recreated -> Available=True")

        self.kubectl_ok("delete", "apiservice", APISERVICE)

        def gone():
            groups = [g["name"] for g in json.loads(self.kubectl_ok("get", "--raw", "/apis")).get("groups", [])]
            return (GROUP not in groups, groups)

        self.wait(f"{GROUP} removed from /apis", gone, timeout=30)
        self.wait(
            f"{WIDGET_SCHEMA} removed from OpenAPI",
            lambda: self.openapi_widget(False, advertised_v3_url),
            timeout=60,
        )
        self.passed("EC2e APIService deleted -> group removed from discovery and its schema from /openapi/v2 + /openapi/v3")

    def openapi_widget(self, want: bool, v3_url: str | None = None) -> tuple[bool, dict]:
        """Whether `WIDGET_SCHEMA` presence in `/openapi/v2`, the `/openapi/v3`
        index, and the direct group-version v3 document URL equals `want`."""
        return openapi_widget_check(
            lambda path: self.admin_https_get(path, {}),
            want=want,
            v3_url=v3_url,
        )

    def run(self) -> dict:
        try:
            # Only the checks are interruptible; the teardown below never is.
            with SIGNALS.interruptible():
                self.start_server()
                version = self.kubectl_ok("version", "--client", "-o", "json")
                check(json.loads(version)["clientVersion"]["gitVersion"] == KUBECTL_VERSION, f"kubectl is not {KUBECTL_VERSION}: {version}")
                self.ec0_discovery()
                front_proxy_ca = self.ec1_extension_auth()
                self.ec2_remote(front_proxy_ca)
        except BaseException:
            log("server log tail:\n" + self.tail_log())
            raise
        finally:
            try:
                if self.mock is not None:
                    self.mock.close()
                    self.mock = None
            finally:
                rc, signalled = self.stop_server()
        try:
            shutdown_verdict(rc, signalled)
        except GateError as e:
            raise GateError(f"{e}; log:\n{self.tail_log()}") from e
        self.passed("EC3 SIGTERM to the running server -> exit 0")
        return gate_report(self.results)


# ---------------------------------------------------------------------------
# Self-test
# ---------------------------------------------------------------------------


class SelfTest(unittest.TestCase):
    def test_pem_certificates(self) -> None:
        with self.assertRaises(GateError):
            pem_certificates("")
        with self.assertRaises(GateError):
            pem_certificates("garbage")
        with self.assertRaises(GateError):
            pem_certificates("-----BEGIN CERTIFICATE-----\nAAAA")

    def test_json_list(self) -> None:
        self.assertEqual(json_list('["X-Remote-User"]', "k"), ["X-Remote-User"])
        for bad in ("[1]", "{}", "nope", '"X"'):
            with self.assertRaises(GateError):
                json_list(bad, "k")

    def test_available_condition(self) -> None:
        a = {"status": {"conditions": [
            {"type": "Other", "status": "True"},
            {"type": "Available", "status": "False", "reason": "MissingEndpoints", "message": "m"},
        ]}}
        self.assertEqual(available_condition(a), ("False", "MissingEndpoints", "m"))
        self.assertEqual(available_condition({}), ("", "", ""))
        self.assertEqual(available_condition({"status": None}), ("", "", ""))

    def test_dialable(self) -> None:
        for ip in ("10.1.2.3", "192.168.1.5", "fd00::1"):
            self.assertTrue(dialable(ip), ip)
        for ip in ("127.0.0.1", "0.0.0.0", "169.254.169.254", "::1", "fe80::1", "224.0.0.1",
                   "255.255.255.255", "::ffff:127.0.0.1", "not-an-ip"):
            self.assertFalse(dialable(ip), ip)
        ip = routable_local_ip()
        self.assertTrue(ip is None or dialable(ip))

    def test_manifests(self) -> None:
        a = apiservice_manifest("PEM")
        self.assertEqual(a["metadata"]["name"], APISERVICE)
        self.assertEqual(base64.b64decode(a["spec"]["caBundle"]), b"PEM")
        self.assertEqual(a["spec"]["service"], {"namespace": NS, "name": SVC, "port": 443})
        ep = endpoints_manifest("10.0.0.9", 8443)
        svc = service_manifest(8443)
        self.assertNotIn("selector", svc["spec"])
        self.assertEqual(ep["subsets"][0]["ports"][0]["name"], svc["spec"]["ports"][0]["name"])
        cmd = server_command("/bin/rk", "/d", 7443)
        for flag in ("--single-node", "--fake-runtime", "--no-proxy", "--ephemeral"):
            self.assertIn(flag, cmd)
        self.assertEqual(cmd[cmd.index("--bind-addr") + 1], "127.0.0.1:7443")

    def test_insecure_manifest_and_openapi_documents(self) -> None:
        a = insecure_apiservice_manifest()
        self.assertTrue(a["spec"]["insecureSkipTLSVerify"])
        self.assertNotIn("caBundle", a["spec"])
        self.assertNotEqual(a["metadata"]["name"], APISERVICE)
        v2, v3 = openapi_v2_document(), openapi_v3_document()
        self.assertTrue(v2_has_widget(v2))
        self.assertTrue(v3_has_widget(v3))
        self.assertFalse(v2_has_widget({"definitions": {}}))
        self.assertFalse(v3_has_widget({}))
        prefix = f"/apis/{GROUP}/{VERSION}/"
        self.assertTrue(all(p.startswith(prefix) for p in v2["paths"]))
        self.assertTrue(all(p.startswith(prefix) for p in v3["paths"]))
        self.assertEqual(openapi_v3_index()["paths"][f"apis/{GROUP}/{VERSION}"]["serverRelativeURL"], OPENAPI_V3_PATH)

    def test_shutdown_verdict(self) -> None:
        shutdown_verdict(0, True)
        for rc, signalled in ((0, False), (None, False), (1, True), (-15, True)):
            with self.assertRaises(GateError):
                shutdown_verdict(rc, signalled)

    def test_stop_server_reports_already_exited(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            g = Gate("unused", "unused", Path(td))
            self.assertEqual(g.stop_server(), (None, False))
            g.proc = subprocess.Popen([sys.executable, "-c", "pass"], start_new_session=True)
            g.proc.wait(timeout=30)
            rc, signalled = g.stop_server()
            self.assertEqual((rc, signalled), (0, False))
            with self.assertRaises(GateError):
                shutdown_verdict(rc, signalled)
            code = ("import signal, sys, time\n"
                    "signal.signal(signal.SIGTERM, lambda *a: sys.exit(0))\n"
                    "print('ready', flush=True)\n"
                    "time.sleep(60)\n")
            g.proc = subprocess.Popen([sys.executable, "-c", code], stdout=subprocess.PIPE, start_new_session=True)
            try:
                self.assertEqual(g.proc.stdout.readline().strip(), b"ready")
            finally:
                g.proc.stdout.close()
            rc, signalled = g.stop_server()
            self.assertEqual((rc, signalled), (0, True))
            shutdown_verdict(rc, signalled)

    def test_gate_report_is_honest_about_scope(self) -> None:
        r = gate_report(["EC0"])
        self.assertIs(r["mock_only"], True)
        self.assertIs(r["counts_for_gate"], False)
        self.assertEqual(len(r["pending_live_checks"]), 2)
        self.assertTrue(any("sample-apiserver" in c for c in r["pending_live_checks"]))
        self.assertTrue(any("KEDA" in c for c in r["pending_live_checks"]))
        json.dumps(r)

    def test_description_survives_optimize(self) -> None:
        self.assertTrue(DESCRIPTION)
        self.assertIn("rk-apiserver-aggregation", DESCRIPTION)
        build_parser()

    def test_peer_common_name(self) -> None:
        cert = {"subject": ((("organizationName", "x"),), (("commonName", "front-proxy-client"),))}
        self.assertEqual(peer_common_name(cert), "front-proxy-client")
        self.assertEqual(peer_common_name(None), "")

    def test_check_survives_optimize(self) -> None:
        with self.assertRaises(GateError):
            check(False, "boom")
        check(True, "fine")

    @unittest.skipUnless(shutil.which("openssl"), "openssl not installed")
    def test_mock_extension_requires_front_proxy_client_cert(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            ext_ca = make_ca(d, "ext-ca")
            fp_ca = make_ca(d, "fp-ca")
            other_ca = make_ca(d, "other-ca")
            srv = make_leaf(d, "serving", ext_ca, server_dns=SERVER_NAME, client=False)
            good = make_leaf(d, FRONT_PROXY_CN, fp_ca, server_dns=None, client=True)
            bad = make_leaf(d, "intruder", other_ca, server_dns=None, client=True)
            mock = MockExtension("127.0.0.1", srv[0], srv[1], fp_ca[0].read_text())
            try:
                def get(client: tuple[Path, Path], path: str = f"/apis/{GROUP}/{VERSION}/flunders") -> tuple[int, dict]:
                    ctx = ssl.create_default_context(cafile=str(ext_ca[0]))
                    ctx.load_cert_chain(str(client[0]), str(client[1]))
                    raw = socket.create_connection(("127.0.0.1", mock.port), timeout=10)
                    tls = ctx.wrap_socket(raw, server_hostname=SERVER_NAME)
                    conn = http.client.HTTPSConnection(SERVER_NAME, mock.port, context=ctx, timeout=10)
                    conn.sock = tls
                    try:
                        conn.request("GET", path, headers={"X-Remote-User": "u", "X-Remote-Group": "g1"})
                        resp = conn.getresponse()
                        return resp.status, json.loads(resp.read())
                    finally:
                        conn.close()

                code, body = get(good)
                self.assertEqual(code, 200)
                self.assertEqual(body["kind"], "FlunderList")
                for path, has in (("/openapi/v2", v2_has_widget), (OPENAPI_V3_PATH, v3_has_widget)):
                    code, doc = get(good, path)
                    self.assertEqual(code, 200)
                    self.assertTrue(has(doc), path)
                code, idx = get(good, "/openapi/v3")
                self.assertEqual(idx, openapi_v3_index())
                self.assertGreaterEqual(mock.connections(), 4)
                hit = mock.requests_for("/flunders")[-1]
                self.assertEqual(hit["client_cn"], FRONT_PROXY_CN)
                self.assertEqual((hit["user"], hit["groups"]), (["u"], ["g1"]))
                self.assertEqual(hit["remote_headers"], ["x-remote-group", "x-remote-user"])
                with self.assertRaises((ssl.SSLError, ConnectionError, OSError)):
                    get(bad)
                self.assertEqual(len(mock.requests_for("/flunders")), 1)
            finally:
                mock.close()


    def test_openapi_deletion_fails_when_v3_document_still_served(self) -> None:
        # Astra R2 P1-4: removing the /openapi/v3 index entry while leaving the
        # previously advertised group-version document URL served MUST fail.
        v3_url = f"{OPENAPI_V3_PATH}?hash=abc123"
        routes: dict[str, tuple[int, bytes]] = {
            "/openapi/v2": (200, json.dumps(openapi_v2_document()).encode()),
            "/openapi/v3": (
                200,
                json.dumps({"paths": {f"apis/{GROUP}/{VERSION}": {"serverRelativeURL": v3_url}}}).encode(),
            ),
            v3_url: (200, json.dumps(openapi_v3_document()).encode()),
            OPENAPI_V3_PATH: (200, json.dumps(openapi_v3_document()).encode()),
        }

        def fetch(path: str) -> tuple[int, bytes]:
            return routes.get(path, (404, b'{"kind":"Status","code":404}'))

        ok, state = openapi_widget_check(fetch, want=True)
        self.assertTrue(ok, state)
        self.assertEqual(state["v3_url"], v3_url)

        # Buggy server drops v2 schema and v3 index entry, but still serves v3 doc.
        routes["/openapi/v2"] = (200, json.dumps({"swagger": "2.0", "definitions": {}}).encode())
        routes["/openapi/v3"] = (200, json.dumps({"paths": {}}).encode())
        ok, state = openapi_widget_check(fetch, want=False, v3_url=v3_url)
        self.assertFalse(ok, state)
        self.assertFalse(state["v2"])
        self.assertFalse(state["v3_index"])
        self.assertFalse(state["v3_removed"])
        self.assertEqual(state["v3_statuses"][v3_url], 200)

        # Transient 500 on the document URL must also fail (require 404).
        routes[v3_url] = (500, b"boom")
        routes[OPENAPI_V3_PATH] = (500, b"boom")
        ok, state = openapi_widget_check(fetch, want=False, v3_url=v3_url)
        self.assertFalse(ok, state)
        self.assertFalse(state["v3_removed"])

        # Only removing the document URL itself (404) satisfies deletion.
        del routes[v3_url]
        del routes[OPENAPI_V3_PATH]
        ok, state = openapi_widget_check(fetch, want=False, v3_url=v3_url)
        self.assertTrue(ok, state)
        self.assertTrue(state["v3_removed"])
        self.assertEqual(state["v3_statuses"], {v3_url: 404, OPENAPI_V3_PATH: 404})

    def test_sigterm_cleans_up_child_and_temp_dir(self) -> None:
        # Astra R2 P1-5: SIGTERM to the gate runner triggers `finally:`
        # teardown, kills & reaps the new-session server process group, and
        # removes the temp work directory.
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            sub_tmp = base / "tmp"
            sub_tmp.mkdir()
            ready_file = base / "ready.json"
            fake_server = base / "fake_server.py"
            fake_kubectl = base / "fake_kubectl.py"
            fake_server.write_text(
                f"#!{sys.executable}\n"
                "import json, os, pathlib, signal, sys, time\n"
                "signal.signal(signal.SIGTERM, lambda *a: sys.exit(0))\n"
                "data_dir = sys.argv[sys.argv.index('--data-dir') + 1]\n"
                f"ready = pathlib.Path({str(ready_file)!r})\n"
                "tmp = ready.with_suffix('.tmp')\n"
                "tmp.write_text(json.dumps({'pid': os.getpid(), 'data_dir': data_dir}))\n"
                "tmp.replace(ready)\n"
                "while True:\n"
                "    time.sleep(1)\n"
            )
            fake_server.chmod(0o755)
            fake_kubectl.write_text(f"#!{sys.executable}\nimport sys\nsys.exit(0)\n")
            fake_kubectl.chmod(0o755)

            env = dict(os.environ)
            env["TMPDIR"] = str(sub_tmp)
            if shutil.which("openssl") is None:
                bin_dir = base / "bin"
                bin_dir.mkdir()
                stub_ssl = bin_dir / "openssl"
                stub_ssl.write_text("#!/bin/sh\nexit 0\n")
                stub_ssl.chmod(0o755)
                env["PATH"] = f"{bin_dir}:{env.get('PATH', '')}"

            runner = subprocess.Popen(
                [
                    sys.executable,
                    str(Path(__file__).resolve()),
                    "--server-bin",
                    str(fake_server),
                    "--kubectl",
                    str(fake_kubectl),
                ],
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            child_pid = None
            try:
                deadline = time.monotonic() + 15.0
                while not ready_file.exists():
                    if runner.poll() is not None:
                        _, err = runner.communicate(timeout=5)
                        self.fail(f"runner exited early (rc={runner.returncode}): {err}")
                    if time.monotonic() > deadline:
                        self.fail("timed out waiting for fake server to start")
                    time.sleep(0.05)

                info = json.loads(ready_file.read_text())
                child_pid = int(info["pid"])
                work_dir = Path(info["data_dir"]).parent
                self.assertTrue(work_dir.exists(), f"work dir missing before SIGTERM: {work_dir}")
                os.kill(child_pid, 0)  # child is alive

                runner.send_signal(signal.SIGTERM)
                _, err = runner.communicate(timeout=15)
                self.assertEqual(runner.returncode, 128 + signal.SIGTERM, err)

                # Both child process and temp work dir must be gone.
                with self.assertRaises(ProcessLookupError):
                    os.kill(child_pid, 0)
                self.assertFalse(work_dir.exists(), f"work dir leaked after SIGTERM: {work_dir}")
                self.assertEqual(list(sub_tmp.iterdir()), [], f"leaked entries in {sub_tmp}")
            finally:
                if runner.poll() is None:
                    runner.kill()
                    runner.wait(timeout=5)
                if child_pid is not None:
                    try:
                        os.killpg(child_pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass

    def test_signal_state_policy(self) -> None:
        # Astra R3 P1-6: signals only interrupt inside `interruptible()`
        # (never inside a nested `deferred()` section); everywhere else they
        # are recorded and applied to the exit code.
        st = SignalState()
        st.handle(signal.SIGTERM)  # teardown / outside the checks
        self.assertEqual((st.pending, st.raised), (signal.SIGTERM, False))
        self.assertEqual(st.exit_code(0), 128 + signal.SIGTERM)
        self.assertEqual(st.exit_code(1), 128 + signal.SIGTERM)
        with self.assertRaises(SignalInterrupt) as cm:
            with st.interruptible():  # already pending: raised on entry
                self.fail("entered an interruptible region with a pending signal")
        self.assertEqual(cm.exception.signum, signal.SIGTERM)

        st = SignalState()
        self.assertEqual(st.exit_code(0), 0)
        with self.assertRaises(SignalInterrupt):
            with st.interruptible():
                with st.deferred():  # launch + registration
                    st.handle(signal.SIGINT)
                    registered = True
                self.fail("the deferred signal was not raised after the section")
        self.assertTrue(registered)
        # Raised once: a second signal during teardown is only recorded.
        with st.interruptible():
            st.handle(signal.SIGTERM)
        self.assertEqual(st.pending, signal.SIGINT)
        self.assertEqual(st.exit_code(0), 128 + signal.SIGINT)

    def test_sigterm_during_stop_server_kills_and_reaps_the_server(self) -> None:
        # Astra R3 P1-6: the first SIGTERM to the gate runner arrives while
        # ordinary teardown waits in `stop_server()` for a server that
        # lingers after its own SIGTERM. Teardown is not interrupted: the
        # server is reaped (never orphaned) and the work dir removed before
        # the runner exits 128 + SIGTERM. Run under -OO.
        linger = 3.0
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            sub_tmp = base / "tmp"
            sub_tmp.mkdir()
            ready_file = base / "ready.json"
            stopping_file = base / "stopping"
            fake_server = base / "fake_server.py"
            fake_kubectl = base / "fake_kubectl.py"
            fake_server.write_text(
                f"#!{sys.executable}\n"
                "import json, os, pathlib, signal, sys, time\n"
                "data_dir = pathlib.Path(sys.argv[sys.argv.index('--data-dir') + 1])\n"
                "data_dir.mkdir(parents=True, exist_ok=True)\n"
                "(data_dir / 'admin.kubeconfig').write_text('fake')\n"
                f"stopping = pathlib.Path({str(stopping_file)!r})\n"
                "def on_term(*_a):\n"
                "    tmp = stopping.with_suffix('.tmp')\n"
                "    tmp.write_text(str(os.getpid()))\n"
                "    tmp.replace(stopping)\n"
                f"    time.sleep({linger})\n"
                "    sys.exit(0)\n"
                "signal.signal(signal.SIGTERM, on_term)\n"
                f"ready = pathlib.Path({str(ready_file)!r})\n"
                "tmp = ready.with_suffix('.tmp')\n"
                "tmp.write_text(json.dumps({'pid': os.getpid(), 'data_dir': str(data_dir)}))\n"
                "tmp.replace(ready)\n"
                "while True:\n"
                "    time.sleep(1)\n"
            )
            fake_server.chmod(0o755)
            # Ready at once; the wrong `kubectl version` then fails the gate,
            # so the runner enters its ordinary (unsignalled) teardown.
            fake_kubectl.write_text(
                f"#!{sys.executable}\n"
                "import sys\n"
                "args = sys.argv[1:]\n"
                "if '/readyz' in args:\n"
                "    print('ok')\n"
                "elif 'version' in args:\n"
                "    print('{\"clientVersion\": {\"gitVersion\": \"v0.0.0-fake\"}}')\n"
                "else:\n"
                "    sys.exit(1)\n"
            )
            fake_kubectl.chmod(0o755)
            env = dict(os.environ)
            env["TMPDIR"] = str(sub_tmp)
            if shutil.which("openssl") is None:
                bin_dir = base / "bin"
                bin_dir.mkdir()
                stub_ssl = bin_dir / "openssl"
                stub_ssl.write_text("#!/bin/sh\nexit 0\n")
                stub_ssl.chmod(0o755)
                env["PATH"] = f"{bin_dir}:{env.get('PATH', '')}"

            runner = subprocess.Popen(
                [
                    sys.executable,
                    "-OO",
                    str(Path(__file__).resolve()),
                    "--server-bin",
                    str(fake_server),
                    "--kubectl",
                    str(fake_kubectl),
                ],
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            child_pid = None
            try:
                deadline = time.monotonic() + 60.0
                while not stopping_file.exists():
                    if runner.poll() is not None:
                        _, err = runner.communicate(timeout=5)
                        self.fail(f"runner exited before stopping the server (rc={runner.returncode}): {err}")
                    if time.monotonic() > deadline:
                        self.fail("timed out waiting for the runner to stop the server")
                    time.sleep(0.05)
                info = json.loads(ready_file.read_text())
                child_pid = int(info["pid"])
                work_dir = Path(info["data_dir"]).parent
                os.kill(child_pid, 0)  # lingering in its SIGTERM handler

                # The runner is inside `stop_server()`, waiting.
                runner.send_signal(signal.SIGTERM)
                _, err = runner.communicate(timeout=60)
                self.assertEqual(runner.returncode, 128 + signal.SIGTERM, err)
                # Reaped before the runner exited: never an orphan.
                with self.assertRaises(ProcessLookupError):
                    os.kill(child_pid, 0)
                self.assertIn("kubectl is not", err)
                self.assertIn("during teardown", err)
                self.assertFalse(work_dir.exists(), f"work dir leaked: {work_dir}")
                self.assertEqual(list(sub_tmp.iterdir()), [], f"leaked entries in {sub_tmp}")
            finally:
                if runner.poll() is None:
                    runner.kill()
                    runner.wait(timeout=5)
                if child_pid is not None:
                    try:
                        os.killpg(child_pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass

    def test_remove_work_dir_fails_on_error(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            d = Path(td) / "locked"
            d.mkdir()
            (d / "file").write_text("x")
            orig = shutil.rmtree
            try:
                def fail_rmtree(_path):
                    raise PermissionError("simulated cleanup failure")

                shutil.rmtree = fail_rmtree
                with self.assertRaises(PermissionError):
                    remove_work_dir(d)
            finally:
                shutil.rmtree = orig
            remove_work_dir(d)
            self.assertFalse(d.exists())

    @unittest.skipUnless(shutil.which("openssl"), "openssl not installed")
    def test_mock_extension_teardown_bounded_with_stalled_tls_handshake(self) -> None:
        # Astra R2 P1-6: stalled TCP clients mid-TLS-handshake must neither
        # block normal mTLS requests nor stall `MockExtension.close()`.
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            ext_ca = make_ca(d, "ext-ca")
            fp_ca = make_ca(d, "fp-ca")
            srv = make_leaf(d, "serving", ext_ca, server_dns=SERVER_NAME, client=False)
            good = make_leaf(d, FRONT_PROXY_CN, fp_ca, server_dns=None, client=True)
            mock = MockExtension(
                "127.0.0.1",
                srv[0],
                srv[1],
                fp_ca[0].read_text(),
                handshake_timeout=2.0,
            )
            stalled: list[socket.socket] = []
            try:
                # 1) Silent TCP connection stalling before ClientHello.
                s1 = socket.create_connection(("127.0.0.1", mock.port), timeout=5)
                stalled.append(s1)
                # 2) Partial TLS record header stalling mid-handshake.
                s2 = socket.create_connection(("127.0.0.1", mock.port), timeout=5)
                s2.sendall(b"\x16\x03\x01\x00\x40")
                stalled.append(s2)

                deadline = time.monotonic() + 5.0
                while mock.connections() < 2 and time.monotonic() < deadline:
                    time.sleep(0.02)
                self.assertGreaterEqual(mock.connections(), 2)

                # A valid mTLS client is still served while stalled clients hang.
                ctx = ssl.create_default_context(cafile=str(ext_ca[0]))
                ctx.load_cert_chain(str(good[0]), str(good[1]))
                raw = socket.create_connection(("127.0.0.1", mock.port), timeout=5)
                tls = ctx.wrap_socket(raw, server_hostname=SERVER_NAME)
                conn = http.client.HTTPSConnection(SERVER_NAME, mock.port, context=ctx, timeout=5)
                conn.sock = tls
                try:
                    conn.request("GET", "/openapi/v3")
                    resp = conn.getresponse()
                    self.assertEqual(resp.status, 200)
                    resp.read()
                finally:
                    conn.close()

                # Close while both stalled TCP clients are still connected:
                # `httpd.shutdown()` must return promptly (far below handshake_timeout).
                t0 = time.monotonic()
                mock.close()
                elapsed = time.monotonic() - t0
                self.assertLess(elapsed, 1.5, f"mock.close() stalled for {elapsed:.2f}s")
                self.assertFalse(mock.thread.is_alive())
            finally:
                for s in stalled:
                    try:
                        s.close()
                    except OSError:
                        pass
                mock.close()


def self_test() -> int:
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(SelfTest)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    return 0 if result.wasSuccessful() else 1


def resolve_kubectl(explicit: str | None) -> str:
    if explicit:
        return explicit
    sys.path.insert(0, str(SKEW_DIR))
    from skewharness import install as skew_install  # noqa: PLC0415

    path = skew_install.resolve(skew_install.default_cache_dir(), "kubectl", KUBECTL_SLOT)
    return str(path)


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(description=DESCRIPTION)
    ap.add_argument("--self-test", action="store_true", help="run helper unit tests only")
    ap.add_argument("--server-bin", help="release rustkube-server-single binary")
    ap.add_argument("--kubectl", help=f"kubectl {KUBECTL_VERSION} (default: pinned, sha256-verified)")
    ap.add_argument("--keep", action="store_true", help="keep the work directory")
    return ap


def main(argv: list[str]) -> int:
    ap = build_parser()
    args = ap.parse_args(argv)
    if args.self_test:
        return self_test()
    if not args.server_bin:
        ap.error("--server-bin is required")
    if shutil.which("openssl") is None:
        log("ERROR: openssl is required to mint the extension server certificates")
        return 1
    kubectl = resolve_kubectl(args.kubectl)
    # From here on a SIGTERM/SIGINT only interrupts the gate checks
    # (`Gate.run`); launch registration, server stop/kill/reap, work-dir
    # removal and report publication always complete, and a signal received
    # during them is applied to the exit code (`128 + signum`).
    prev_signals = install_signal_handlers()
    try:
        return SIGNALS.exit_code(run_gate(args, kubectl))
    finally:
        restore_signal_handlers(prev_signals)


def run_gate(args: argparse.Namespace, kubectl: str) -> int:
    rc = 0
    summary = None
    work = Path(tempfile.mkdtemp(prefix="rk-aggregation-"))
    try:
        summary = Gate(args.server_bin, kubectl, work).run()
    except SignalInterrupt as e:
        log(f"INTERRUPTED {e}")
        rc = 128 + e.signum
    except GateError as e:
        log(f"FAIL {e}")
        rc = 1
    except (KeyError, IndexError, TypeError, ValueError, OSError, subprocess.SubprocessError) as e:
        # Unexpected shapes (`KeyError`), `TimeoutExpired`, `JSONDecodeError`
        # (a `ValueError`): a failure, never a leaked work dir.
        log(f"FAIL unexpected {type(e).__name__}: {e}")
        rc = 1
    finally:
        if args.keep:
            log(f"work dir kept: {work}")
        else:
            try:
                remove_work_dir(work)
            except OSError as e:
                log(f"FAIL cleanup {work}: {e}")
                if rc == 0:
                    rc = 1
    return publish_report(summary, rc)


def publish_report(summary: dict | None, rc: int) -> int:
    """Publishes the JSON report in one write -- only for a passing run no
    signal interrupted; a signal received during teardown turns the
    outcome into `128 + signum` instead."""
    rc = SIGNALS.exit_code(rc)
    if SIGNALS.pending is not None and not SIGNALS.raised:
        log(f"INTERRUPTED by signal {SIGNALS.pending} during teardown (deferred until it completed)")
    if rc != 0:
        return rc
    sys.stdout.write(json.dumps(summary, indent=2) + "\n")
    sys.stdout.flush()
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
