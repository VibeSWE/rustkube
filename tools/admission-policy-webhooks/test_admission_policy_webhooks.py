#!/usr/bin/env python3
"""Release gate `rk-admission-policy-webhooks` (shipped-server definition of done).

Drives the RELEASE `rustkube-server-single` binary (`server --single-node
--fake-runtime --no-proxy`, durable RaftStore) with a real, sha256-pinned
`kubectl v1.37.3` and a local HTTPS admission webhook server, and proves:

* discovery: `admissionregistration.k8s.io/v1` is served with exactly the six
  upstream resources (`kubectl api-versions` / `kubectl api-resources`), and
  stored objects carry the upstream `SetDefaults_*` values;
* `ValidatingAdmissionPolicy` + binding created through the API are compiled
  and enforced live (deny with the upstream message, admit valid objects,
  binding `namespaceSelector` scoping, invalid CEL refused with `Invalid`,
  live removal on delete);
* `MutatingAdmissionPolicy` + binding mutate live;
* `MutatingWebhookConfiguration` / `ValidatingWebhookConfiguration` against a
  local HTTPS server: `caBundle` trust (a certificate from an untrusted CA is
  refused before any HTTP byte is sent: `failurePolicy: Fail` rejects,
  `Ignore` admits), `timeoutSeconds` (a slow webhook is cut off at the
  deadline under both policies), webhook deny / patch, and
  `reinvocationPolicy: IfNeeded` vs `Never`;
* restart: after a server restart the persisted policy is enforced on the
  very first request.

The webhook server binds the host's primary non-loopback IPv4 address: the
API server never dials loopback, link-local or metadata addresses.

Every check uses explicit comparisons (no `assert`), so the gate behaves
identically under `PYTHONOPTIMIZE=1`. `--self-test` runs the offline unit
tests of the harness itself (no binaries, no network).
"""

from __future__ import annotations

import argparse
import base64
import http.server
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
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parent.parent
SKEW_DIR = REPO_ROOT / "tools" / "kubectl-skew-harness"

GROUP = "admissionregistration.k8s.io"
GROUP_VERSION = f"{GROUP}/v1"
RESOURCES = frozenset(
    {
        "mutatingadmissionpolicies",
        "mutatingadmissionpolicybindings",
        "mutatingwebhookconfigurations",
        "validatingadmissionpolicies",
        "validatingadmissionpolicybindings",
        "validatingwebhookconfigurations",
    }
)
KUBECTL_SLOT = "1.37"
KUBECTL_VERSION = "v1.37.3"
# How long a freshly written policy / webhook may take to be enforced.
LIVE_DEADLINE_S = 20.0
SLOW_WEBHOOK_S = 4.0
WEBHOOK_TIMEOUT_S = 1


class GateFailure(Exception):
    """One failed check."""


def fail(msg: str) -> None:
    raise GateFailure(msg)


# ---------------------------------------------------------------------------
# Pure helpers (unit-tested by --self-test)
# ---------------------------------------------------------------------------


def usable_webhook_ip(ip: str) -> bool:
    """The API server refuses loopback, link-local, unspecified and multicast
    webhook destinations; the test webhook must listen elsewhere."""
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return not (a.is_loopback or a.is_link_local or a.is_unspecified or a.is_multicast)


def review_response(review: dict, allowed: bool, *, message: str = "", patch: list | None = None) -> dict:
    """An `admission.k8s.io/v1` AdmissionReview response echoing the request uid."""
    req = review.get("request") or {}
    resp: dict = {"uid": req.get("uid", ""), "allowed": allowed}
    if not allowed:
        resp["status"] = {"code": 403, "message": message}
    if patch:
        resp["patchType"] = "JSONPatch"
        resp["patch"] = base64.b64encode(json.dumps(patch).encode()).decode()
    return {"apiVersion": "admission.k8s.io/v1", "kind": "AdmissionReview", "response": resp}


def label_patch(obj: dict, key: str, value: str) -> list:
    """RFC 6902 ops setting `metadata.labels[key] = value`."""
    labels = (obj.get("metadata") or {}).get("labels")
    if labels is None:
        return [{"op": "add", "path": "/metadata/labels", "value": {key: value}}]
    escaped = key.replace("~", "~0").replace("/", "~1")
    return [{"op": "add", "path": f"/metadata/labels/{escaped}", "value": value}]


def apply_json_patch_labels(obj: dict, patch: list) -> dict:
    """Applies the label-only patches this harness emits (self-test only)."""
    out = json.loads(json.dumps(obj))
    for op in patch:
        if op.get("op") != "add":
            raise ValueError(op)
        path = op["path"]
        if path == "/metadata/labels":
            out.setdefault("metadata", {})["labels"] = dict(op["value"])
        elif path.startswith("/metadata/labels/"):
            key = path.rsplit("/", 1)[1].replace("~1", "/").replace("~0", "~")
            out.setdefault("metadata", {}).setdefault("labels", {})[key] = op["value"]
        else:
            raise ValueError(path)
    return out


class _Interrupted(BaseException):
    """Raised by SIGTERM/SIGINT handlers so `finally` reaps the server."""

    def __init__(self, signum: int) -> None:
        super().__init__(f"interrupted by signal {signum}")
        self.signum = signum


class WebhookLogic:
    """The admission decisions of the test webhook server (thread-safe)."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.calls: list[tuple[str, str, str, str]] = []  # (path, namespace, name, peer_cn)
        # TLS handshakes the client aborted (it refused our certificate).
        self.tls_rejections = 0

    def tls_rejected(self) -> None:
        with self.lock:
            self.tls_rejections += 1

    def rejections(self) -> int:
        with self.lock:
            return self.tls_rejections

    def record(self, path: str, obj: dict, peer_cn: str = "") -> None:
        meta = obj.get("metadata") or {}
        with self.lock:
            self.calls.append((path, meta.get("namespace", ""), meta.get("name", ""), peer_cn))

    def count(self, path: str, name: str | None = None) -> int:
        with self.lock:
            return sum(1 for p, _, n, _ in self.calls if p == path and (name is None or n == name))

    def peer_cns(self, path: str, name: str | None = None) -> list[str]:
        with self.lock:
            return [cn for p, _, n, cn in self.calls if p == path and (name is None or n == name)]

    def handle(self, path: str, review: dict, *, peer_cn: str = "") -> dict:
        req = review.get("request") or {}
        obj = req.get("object") or {}
        self.record(path, obj, peer_cn)
        labels = (obj.get("metadata") or {}).get("labels") or {}
        data = obj.get("data") or {}
        if path == "/validate-deny":
            if "forbidden" in data:
                return review_response(review, False, message="rk-webhook says no")
            if labels.get("rk-webhook-mutated") != "true":
                return review_response(
                    review, False, message="missing mutation label rk-webhook-mutated=true"
                )
            return review_response(review, True)
        if path == "/mtls-validate":
            if peer_cn != "rk-apiserver-webhook-client":
                return review_response(review, False, message=f"unexpected mTLS peer CN: {peer_cn!r}")
            if "forbidden" in data:
                return review_response(review, False, message="rk-mtls-webhook says no")
            return review_response(review, True)
        if path == "/mutate-label":
            return review_response(review, True, patch=label_patch(obj, "rk-webhook-mutated", "true"))
        if path == "/reinvoke-a":
            saw = "true" if labels.get("rk-b") == "true" else "false"
            return review_response(review, True, patch=label_patch(obj, "rk-a-saw-b", saw))
        if path == "/reinvoke-b":
            return review_response(review, True, patch=label_patch(obj, "rk-b", "true"))
        if path == "/slow":
            time.sleep(SLOW_WEBHOOK_S)
            return review_response(review, True)
        # `/untrusted*`, `/allow`, `/defaults`: allow.
        return review_response(review, True)


# ---------------------------------------------------------------------------
# PKI (openssl CLI) and the HTTPS webhook server
# ---------------------------------------------------------------------------


def run(cmd: list, **kw) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, capture_output=True, text=True, check=False, **kw)


def openssl(*args: str, cwd: Path) -> None:
    r = run(["openssl", *args], cwd=cwd)
    if r.returncode != 0:
        fail(f"openssl {' '.join(args[:2])}: {r.stderr.strip()}")


def make_ca(d: Path, name: str) -> None:
    openssl(
        "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
        "-keyout", f"{name}.key", "-out", f"{name}.crt", "-days", "2", "-subj", f"/CN={name}",
        "-addext", "basicConstraints=critical,CA:TRUE",
        "-addext", "keyUsage=critical,keyCertSign,cRLSign",
        cwd=d,
    )


def make_client_cert(d: Path, name: str, cn: str, ca: str) -> tuple[Path, Path]:
    openssl(
        "req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
        "-keyout", f"{name}.key", "-out", f"{name}.csr", "-subj", f"/CN={cn}",
        cwd=d,
    )
    (d / f"{name}.ext").write_text(
        "basicConstraints=critical,CA:FALSE\n"
        "keyUsage=critical,digitalSignature\n"
        "extendedKeyUsage=clientAuth\n"
    )
    openssl(
        "x509", "-req", "-in", f"{name}.csr", "-CA", f"{ca}.crt", "-CAkey", f"{ca}.key",
        "-CAcreateserial", "-out", f"{name}.crt", "-days", "2", "-extfile", f"{name}.ext",
        cwd=d,
    )
    key_path = d / f"{name}.key"
    os.chmod(key_path, 0o600)
    return d / f"{name}.crt", key_path


def make_pki(d: Path, ip: str) -> dict:
    """A trusted CA, an untrusted CA, a server cert (IP SAN) from the trusted
    CA, and a separate webhook-client CA + client cert for mTLS."""
    d.mkdir(parents=True, exist_ok=True)
    make_ca(d, "trusted-ca")
    make_ca(d, "rogue-ca")
    make_ca(d, "webhook-client-ca")
    openssl(
        "req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
        "-keyout", "server.key", "-out", "server.csr", "-subj", "/CN=rk-test-webhook",
        cwd=d,
    )
    (d / "server.ext").write_text(
        f"basicConstraints=critical,CA:FALSE\n"
        f"keyUsage=critical,digitalSignature\n"
        f"extendedKeyUsage=serverAuth\n"
        f"subjectAltName=IP:{ip}\n"
    )
    openssl(
        "x509", "-req", "-in", "server.csr", "-CA", "trusted-ca.crt", "-CAkey", "trusted-ca.key",
        "-CAcreateserial", "-out", "server.crt", "-days", "2", "-extfile", "server.ext",
        cwd=d,
    )
    client_cert, client_key = make_client_cert(
        d, "webhook-client", "rk-apiserver-webhook-client", "webhook-client-ca"
    )
    rogue_client_cert, rogue_client_key = make_client_cert(
        d, "rogue-client", "rk-rogue-client", "rogue-ca"
    )
    return {
        "trusted": base64.b64encode((d / "trusted-ca.crt").read_bytes()).decode(),
        "rogue": base64.b64encode((d / "rogue-ca.crt").read_bytes()).decode(),
        "cert": d / "server.crt",
        "key": d / "server.key",
        "client_ca": d / "webhook-client-ca.crt",
        "client_cert": client_cert,
        "client_key": client_key,
        "rogue_client_cert": rogue_client_cert,
        "rogue_client_key": rogue_client_key,
    }


def _peer_cn(sock) -> str:
    try:
        cert = sock.getpeercert()
    except (AttributeError, ssl.SSLError, OSError):
        return ""
    if not cert:
        return ""
    for rdn in cert.get("subject", ()):
        for k, v in rdn:
            if k == "commonName":
                return str(v)
    return ""


class _Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    logic: WebhookLogic

    def do_POST(self) -> None:  # noqa: N802 (http.server API)
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n)
        peer_cn = _peer_cn(self.connection)
        try:
            review = json.loads(body)
            out = json.dumps(
                self.logic.handle(self.path.split("?", 1)[0], review, peer_cn=peer_cn)
            ).encode()
            code = 200
        except (ValueError, KeyError) as e:
            out, code = str(e).encode(), 400
        try:
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(out)))
            self.end_headers()
            self.wfile.write(out)
        except OSError:
            pass  # the API server gave up (timeout check)

    def log_message(self, *_args) -> None:
        pass


class _TlsServer(http.server.ThreadingHTTPServer):
    """Counts handshakes the client aborted (an untrusted certificate)."""

    logic: WebhookLogic

    def get_request(self):
        try:
            return super().get_request()
        except ssl.SSLError:
            self.logic.tls_rejected()
            raise

    def handle_error(self, request, client_address) -> None:
        pass  # a client hanging up mid-request (timeouts) is expected


class WebhookServer:
    def __init__(
        self,
        ip: str,
        cert: Path,
        key: Path,
        logic: WebhookLogic,
        *,
        client_ca: Path | None = None,
    ) -> None:
        handler = type("Handler", (_Handler,), {"logic": logic})
        server_cls = type("TlsServer", (_TlsServer,), {"logic": logic})
        self.httpd = server_cls((ip, 0), handler)
        self.httpd.daemon_threads = True
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(str(cert), str(key))
        if client_ca is not None:
            ctx.verify_mode = ssl.CERT_REQUIRED
            ctx.load_verify_locations(cafile=str(client_ca))
        self.httpd.socket = ctx.wrap_socket(self.httpd.socket, server_side=True)
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    def __enter__(self) -> "WebhookServer":
        self.thread.start()
        return self

    def __exit__(self, *_exc) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()


def primary_ipv4() -> str:
    """The source address the host would use for an off-host route (no
    packet is sent)."""
    for probe in ("192.0.2.1", "10.255.255.255"):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.connect((probe, 9))
            ip = s.getsockname()[0]
        except OSError:
            continue
        finally:
            s.close()
        if usable_webhook_ip(ip):
            return ip
    fail("no non-loopback IPv4 address for the test webhook server")
    return ""


# ---------------------------------------------------------------------------
# The server under test and kubectl
# ---------------------------------------------------------------------------


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Server:
    def __init__(
        self,
        binary: Path,
        work: Path,
        *,
        client_cert: Path | None = None,
        client_key: Path | None = None,
    ) -> None:
        self.binary = binary
        self.data = work / "data"
        self.log_path = work / "server.log"
        self.port = free_port()
        self.client_cert = client_cert
        self.client_key = client_key
        self.proc: subprocess.Popen | None = None

    @property
    def kubeconfig(self) -> Path:
        return self.data / "admin.kubeconfig"

    def start(self) -> None:
        log = open(self.log_path, "ab")  # noqa: SIM115 (owned by the child)
        cmd = [
            str(self.binary), "server", "--single-node",
            "--data-dir", str(self.data),
            "--bind-addr", f"127.0.0.1:{self.port}",
            "--no-metrics", "--fake-runtime", "--no-proxy", "--allow-volatile-wal",
        ]
        if self.client_cert is not None and self.client_key is not None:
            cmd.extend([
                "--admission-webhook-client-cert", str(self.client_cert),
                "--admission-webhook-client-key", str(self.client_key),
            ])
        self.proc = subprocess.Popen(
            cmd,
            stdout=log, stderr=subprocess.STDOUT, start_new_session=True,
        )
        log.close()

    def stop(self) -> None:
        if self.proc is None or self.proc.poll() is not None:
            return
        os.killpg(self.proc.pid, signal.SIGTERM)
        try:
            self.proc.wait(60)
        except subprocess.TimeoutExpired:
            os.killpg(self.proc.pid, signal.SIGKILL)
            self.proc.wait(10)

    def tail(self, n: int = 40) -> str:
        try:
            return "\n".join(self.log_path.read_text(errors="replace").splitlines()[-n:])
        except OSError:
            return ""


class Kubectl:
    def __init__(self, binary: Path, server: Server, home: Path) -> None:
        self.binary = binary
        self.server = server
        self.env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(home)}

    def __call__(self, *args: str, stdin: str | None = None, timeout: float = 60) -> subprocess.CompletedProcess:
        return subprocess.run(
            [str(self.binary), "--kubeconfig", str(self.server.kubeconfig), *args],
            input=stdin, capture_output=True, text=True, env=self.env, timeout=timeout, check=False,
        )

    def ok(self, *args: str, stdin: str | None = None) -> str:
        r = self(*args, stdin=stdin)
        if r.returncode != 0:
            fail(f"kubectl {' '.join(args)}: rc={r.returncode}: {r.stderr.strip()}")
        return r.stdout

    def apply(self, obj: dict) -> None:
        self.ok("apply", "-f", "-", stdin=json.dumps(obj))

    def wait_ready(self, deadline_s: float = 180) -> None:
        end = time.monotonic() + deadline_s
        last = ""
        while time.monotonic() < end:
            if self.server.proc is not None and self.server.proc.poll() is not None:
                fail(f"server exited rc={self.server.proc.returncode}:\n{self.server.tail()}")
            if self.server.kubeconfig.exists():
                r = self("get", "--raw=/readyz", timeout=10)
                if r.returncode == 0 and r.stdout.strip() == "ok":
                    return
                last = (r.stdout + r.stderr).strip()[-300:]
            time.sleep(0.5)
        fail(f"server not ready within {deadline_s}s: {last}\n{self.server.tail()}")


# ---------------------------------------------------------------------------
# Object builders
# ---------------------------------------------------------------------------

CM_RULE = {"operations": ["CREATE"], "apiGroups": [""], "apiVersions": ["v1"], "resources": ["configmaps"]}


def gate_selector(gate: str) -> dict:
    return {"matchLabels": {"rk-gate": gate}}


def webhook(name: str, url: str, ca: str, gate: str, **extra) -> dict:
    w = {
        "name": name,
        "clientConfig": {"url": url, "caBundle": ca},
        "rules": [CM_RULE],
        "sideEffects": "None",
        "admissionReviewVersions": ["v1"],
        "namespaceSelector": gate_selector(gate),
    }
    w.update(extra)
    return w


def vwc(name: str, *hooks: dict) -> dict:
    return {"apiVersion": GROUP_VERSION, "kind": "ValidatingWebhookConfiguration",
            "metadata": {"name": name}, "webhooks": list(hooks)}


def mwc(name: str, *hooks: dict) -> dict:
    return {"apiVersion": GROUP_VERSION, "kind": "MutatingWebhookConfiguration",
            "metadata": {"name": name}, "webhooks": list(hooks)}


def vap(name: str, expression: str, message: str) -> dict:
    return {
        "apiVersion": GROUP_VERSION, "kind": "ValidatingAdmissionPolicy", "metadata": {"name": name},
        "spec": {
            "failurePolicy": "Fail",
            "matchConstraints": {"resourceRules": [{**CM_RULE, "operations": ["CREATE", "UPDATE"]}]},
            "validations": [{"expression": expression, "message": message}],
        },
    }


def vap_binding(name: str, policy: str, gate: str) -> dict:
    return {
        "apiVersion": GROUP_VERSION, "kind": "ValidatingAdmissionPolicyBinding", "metadata": {"name": name},
        "spec": {"policyName": policy, "validationActions": ["Deny"],
                 "matchResources": {"namespaceSelector": gate_selector(gate)}},
    }


def map_policy(name: str) -> dict:
    return {
        "apiVersion": GROUP_VERSION, "kind": "MutatingAdmissionPolicy", "metadata": {"name": name},
        "spec": {
            "matchConstraints": {"resourceRules": [CM_RULE]},
            "reinvocationPolicy": "Never",
            "mutations": [{
                "patchType": "ApplyConfiguration",
                "applyConfiguration": {
                    "expression": "Object{metadata: Object.metadata{labels: {'rk-map': 'applied'}}}",
                },
            }],
        },
    }


def map_binding(name: str, policy: str, gate: str) -> dict:
    return {
        "apiVersion": GROUP_VERSION, "kind": "MutatingAdmissionPolicyBinding", "metadata": {"name": name},
        "spec": {"policyName": policy, "matchResources": {"namespaceSelector": gate_selector(gate)}},
    }


# ---------------------------------------------------------------------------
# The gate
# ---------------------------------------------------------------------------


class Gate:
    def __init__(
        self,
        kubectl: Kubectl,
        server: Server,
        logic: WebhookLogic,
        base_url: str,
        mtls_base_url: str,
        pki: dict,
    ) -> None:
        self.k = kubectl
        self.server = server
        self.logic = logic
        self.base = base_url
        self.mtls_base = mtls_base_url
        self.pki = pki
        self.seq = 0
        self.results: list[tuple[str, bool, str]] = []

    def check(self, name: str, fn) -> None:
        t0 = time.monotonic()
        try:
            detail = fn() or ""
            self.results.append((name, True, detail))
            print(f"PASS {name} ({time.monotonic() - t0:.1f}s) {detail}", flush=True)
        except GateFailure as e:
            self.results.append((name, False, str(e)))
            print(f"FAIL {name}: {e}", flush=True)

    # -- helpers ---------------------------------------------------------

    def namespace(self, ns: str, gate: str) -> None:
        self.k.ok("create", "namespace", ns)
        self.k.ok("label", "namespace", ns, f"rk-gate={gate}")

    def cm_name(self, prefix: str) -> str:
        self.seq += 1
        return f"{prefix}-{self.seq}"

    def create_cm(self, ns: str, name: str, key: str = "ok") -> subprocess.CompletedProcess:
        return self.k("create", "configmap", name, "-n", ns, f"--from-literal={key}=1")

    def labels_of(self, ns: str, name: str) -> dict:
        return (json.loads(self.k.ok("get", "configmap", name, "-n", ns, "-o", "json"))["metadata"]
                .get("labels") or {})

    def until_denied_timed(self, ns: str, prefix: str, key: str, want: str) -> tuple[str, float]:
        """Retries a create until the freshly written configuration rejects
        it (live install); returns `(rejection, elapsed_seconds_of_that_call)`."""
        end = time.monotonic() + LIVE_DEADLINE_S
        last = ""
        while time.monotonic() < end:
            t0 = time.monotonic()
            r = self.create_cm(ns, self.cm_name(prefix), key)
            elapsed = time.monotonic() - t0
            if r.returncode != 0:
                if want in r.stderr:
                    return r.stderr.strip(), elapsed
                last = r.stderr.strip()
            time.sleep(0.2)
        fail(f"never rejected with {want!r} within {LIVE_DEADLINE_S}s (last: {last!r})")
        return "", 0.0

    def until_denied(self, ns: str, prefix: str, key: str, want: str) -> str:
        msg, _ = self.until_denied_timed(ns, prefix, key, want)
        return msg

    def until_labeled(self, ns: str, prefix: str, key: str, value: str) -> str:
        end = time.monotonic() + LIVE_DEADLINE_S
        while time.monotonic() < end:
            name = self.cm_name(prefix)
            r = self.create_cm(ns, name)
            if r.returncode != 0:
                fail(f"create {ns}/{name}: {r.stderr.strip()}")
            if self.labels_of(ns, name).get(key) == value:
                return name
            time.sleep(0.2)
        fail(f"no configmap labeled {key}={value} within {LIVE_DEADLINE_S}s")
        return ""

    # -- checks ----------------------------------------------------------

    def discovery(self) -> str:
        versions = self.k.ok("api-versions").split()
        if GROUP_VERSION not in versions:
            fail(f"{GROUP_VERSION} not in `kubectl api-versions`: {versions}")
        out = self.k.ok("api-resources", f"--api-group={GROUP}", "-o", "name")
        got = {line.split(".", 1)[0] for line in out.split() if line}
        if got != RESOURCES:
            fail(f"api-resources {sorted(got)} != {sorted(RESOURCES)}")
        wide = self.k.ok("api-resources", f"--api-group={GROUP}", "--no-headers")
        for line in wide.splitlines():
            cols = line.split()
            if not cols or cols[-2:-1] != ["false"]:
                fail(f"not cluster-scoped: {line!r}")
        for r in sorted(RESOURCES):
            self.k.ok("get", f"{r}.{GROUP}")
        return f"{len(got)} resources"

    def defaults(self) -> str:
        cfg = vwc("rk-defaults", {
            "name": "defaults.rk.example.com",
            "clientConfig": {"url": f"{self.base}/allow", "caBundle": self.pki["trusted"]},
            "rules": [{"operations": ["CREATE"], "apiGroups": [""], "apiVersions": ["v1"],
                       "resources": ["configmaps"]}],
            "sideEffects": "None", "admissionReviewVersions": ["v1"],
            "namespaceSelector": gate_selector("defaults-never-matches"),
        })
        self.k.apply(cfg)
        got = json.loads(self.k.ok("get", "validatingwebhookconfiguration", "rk-defaults", "-o", "json"))
        w = got["webhooks"][0]
        want = {"failurePolicy": "Fail", "matchPolicy": "Equivalent", "timeoutSeconds": 10}
        for k, v in want.items():
            if w.get(k) != v:
                fail(f"webhooks[0].{k} = {w.get(k)!r}, want {v!r}")
        if w.get("objectSelector") != {} or w["rules"][0].get("scope") != "*":
            fail(f"objectSelector / rules[0].scope not defaulted: {w}")
        if got["metadata"].get("generation") != 1:
            fail(f"generation {got['metadata'].get('generation')!r} != 1")
        bad = vwc("rk-bad", {**cfg["webhooks"][0], "sideEffects": "Some"})
        r = self.k("apply", "-f", "-", stdin=json.dumps(bad))
        if r.returncode == 0 or "Unsupported value" not in r.stderr:
            fail(f"v1 sideEffects: Some accepted / wrong error: {r.stderr.strip()}")
        self.k.ok("delete", "validatingwebhookconfiguration", "rk-defaults")
        return "failurePolicy/matchPolicy/timeoutSeconds/objectSelector/scope defaulted; sideEffects validated"

    def vap_enforced(self) -> str:
        self.namespace("rk-vap", "vap")
        self.namespace("rk-vap-unbound", "vap-unbound")
        self.k.apply(vap("rk-no-forbidden", "!has(object.data) || !('forbidden' in object.data)",
                         "forbidden key is not allowed"))
        self.k.apply(vap_binding("rk-no-forbidden-binding", "rk-no-forbidden", "vap"))
        want = ("ValidatingAdmissionPolicy 'rk-no-forbidden' with binding 'rk-no-forbidden-binding' "
                "denied request: forbidden key is not allowed")
        msg = self.until_denied("rk-vap", "bad", "forbidden", want)
        r = self.create_cm("rk-vap", self.cm_name("good"))
        if r.returncode != 0:
            fail(f"valid configmap rejected: {r.stderr.strip()}")
        r = self.create_cm("rk-vap-unbound", self.cm_name("bad"), "forbidden")
        if r.returncode != 0:
            fail(f"binding namespaceSelector ignored: {r.stderr.strip()}")
        return msg.splitlines()[-1][:160]

    def vap_invalid_cel(self) -> str:
        r = self.k("apply", "-f", "-", stdin=json.dumps(vap("rk-bad-cel", "object.data.(", "x")))
        if r.returncode == 0 or "Invalid" not in r.stderr:
            fail(f"uncompilable CEL accepted / wrong error: rc={r.returncode} {r.stderr.strip()}")
        return r.stderr.strip().splitlines()[-1][:160]

    def map_enforced(self) -> str:
        self.namespace("rk-map", "map")
        self.k.apply(map_policy("rk-label"))
        self.k.apply(map_binding("rk-label-binding", "rk-label", "map"))
        name = self.until_labeled("rk-map", "cm", "rk-map", "applied")
        return f"rk-map/{name} labeled rk-map=applied"

    def webhooks_trusted(self) -> str:
        self.namespace("rk-wh", "wh")
        ca = self.pki["trusted"]
        # Install mutating webhook first and confirm it is live, then install
        # the validating webhook which REQUIRES `rk-webhook-mutated=true`
        # (proving mutating webhooks run before validating webhooks).
        self.k.apply(mwc("rk-mutate", webhook("mutate.rk.example.com", f"{self.base}/mutate-label", ca, "wh")))
        self.until_labeled("rk-wh", "mut-ready", "rk-webhook-mutated", "true")
        self.k.apply(vwc("rk-deny", webhook("deny.rk.example.com", f"{self.base}/validate-deny", ca, "wh")))
        want = 'admission webhook "deny.rk.example.com" denied the request: rk-webhook says no'
        self.until_denied("rk-wh", "bad", "forbidden", want)
        name = self.until_labeled("rk-wh", "good", "rk-webhook-mutated", "true")
        if self.logic.count("/validate-deny", name) != 1 or self.logic.count("/mutate-label", name) != 1:
            fail(f"webhook call counts for {name}: validate={self.logic.count('/validate-deny', name)} "
                 f"mutate={self.logic.count('/mutate-label', name)}")
        return "caBundle-trusted mutate-before-validate ordering + deny + JSONPatch"

    def webhooks_mtls(self) -> str:
        self.namespace("rk-mtls", "mtls")
        ca = self.pki["trusted"]
        self.k.apply(
            vwc("rk-mtls", webhook("mtls.rk.example.com", f"{self.mtls_base}/mtls-validate", ca, "mtls"))
        )
        want = 'admission webhook "mtls.rk.example.com" denied the request: rk-mtls-webhook says no'
        self.until_denied("rk-mtls", "bad", "forbidden", want)
        name = self.cm_name("good")
        r = self.create_cm("rk-mtls", name)
        if r.returncode != 0:
            fail(f"mTLS webhook rejected valid configmap: {r.stderr.strip()}")
        cns = self.logic.peer_cns("/mtls-validate", name)
        if cns != ["rk-apiserver-webhook-client"]:
            fail(f"mTLS webhook did not verify expected client cert CN for {name}: got {cns!r}")
        return f"CERT_REQUIRED mTLS verified CN={cns[0]}"

    def webhooks_untrusted(self) -> str:
        rogue = self.pki["rogue"]
        out = []
        for policy, gate in (("Fail", "untrusted-fail"), ("Ignore", "untrusted-ignore")):
            ns = f"rk-{gate}"
            self.namespace(ns, gate)
            path = f"/untrusted-{policy.lower()}"
            self.k.apply(vwc(f"rk-{gate}", webhook(f"{gate}.rk.example.com", f"{self.base}{path}", rogue,
                                                   gate, failurePolicy=policy)))
            if policy == "Fail":
                msg = self.until_denied(ns, "cm", "ok", f'failed calling webhook "{gate}.rk.example.com"')
                low = msg.lower()
                if not any(s in low for s in ("certificate", "unknownissuer", "x509", "tls")):
                    fail(f"rejection is not a TLS trust failure: {msg}")
                out.append("Fail rejects")
            else:
                # Every create is admitted; the configuration is live once the
                # API server attempts the call and aborts the TLS handshake on
                # our (untrusted) certificate.
                before = self.logic.rejections()
                end = time.monotonic() + LIVE_DEADLINE_S
                while self.logic.rejections() == before and time.monotonic() < end:
                    r = self.create_cm(ns, self.cm_name("cm"))
                    if r.returncode != 0:
                        fail(f"failurePolicy Ignore rejected: {r.stderr.strip()}")
                if self.logic.rejections() == before:
                    fail("Ignore webhook never attempted a TLS handshake")
                out.append("Ignore admits (handshake refused)")
            if self.logic.count(path) != 0:
                fail(f"untrusted webhook {path} received {self.logic.count(path)} HTTP requests")
        return ", ".join(out) + "; zero requests reached the untrusted endpoint"

    def webhooks_timeout(self) -> str:
        out = []
        min_deadline = WEBHOOK_TIMEOUT_S * 0.8
        for policy, gate in (("Fail", "timeout-fail"), ("Ignore", "timeout-ignore")):
            ns = f"rk-{gate}"
            self.namespace(ns, gate)
            self.k.apply(vwc(f"rk-{gate}", webhook(f"{gate}.rk.example.com", f"{self.base}/slow",
                                                   self.pki["trusted"], gate, failurePolicy=policy,
                                                   timeoutSeconds=WEBHOOK_TIMEOUT_S)))
            before = self.logic.count("/slow")
            if policy == "Fail":
                msg, elapsed = self.until_denied_timed(
                    ns, "cm", "ok", f'failed calling webhook "{gate}.rk.example.com"'
                )
                if "deadline" not in msg.lower():
                    fail(f"rejection is not a deadline error: {msg}")
                if self.logic.count("/slow") <= before:
                    fail("Fail timeout webhook /slow never received a request")
                if elapsed < min_deadline or elapsed >= SLOW_WEBHOOK_S:
                    fail(f"Fail timeout elapsed {elapsed:.2f}s outside [{min_deadline:.1f}s, {SLOW_WEBHOOK_S:.1f}s)")
                out.append(f"Fail rejects ({elapsed:.2f}s)")
            else:
                took = 0.0
                end = time.monotonic() + LIVE_DEADLINE_S
                while self.logic.count("/slow") == before and time.monotonic() < end:
                    t0 = time.monotonic()
                    r = self.create_cm(ns, self.cm_name("cm"))
                    took = time.monotonic() - t0
                    if r.returncode != 0:
                        fail(f"failurePolicy Ignore rejected: {r.stderr.strip()}")
                if self.logic.count("/slow") == before:
                    fail("Ignore webhook never called")
                if took < min_deadline or took >= SLOW_WEBHOOK_S:
                    fail(f"Ignore create took {took:.2f}s outside [{min_deadline:.1f}s, {SLOW_WEBHOOK_S:.1f}s)")
                out.append(f"Ignore admits after the deadline ({took:.2f}s < {SLOW_WEBHOOK_S}s)")
        return "; ".join(out)

    def reinvocation(self) -> str:
        ca = self.pki["trusted"]
        self.namespace("rk-reinv-ifneeded", "reinv-ifneeded")
        self.namespace("rk-reinv-never", "reinv-never")
        both = {"matchExpressions": [{"key": "rk-gate", "operator": "In",
                                      "values": ["reinv-ifneeded", "reinv-never"]}]}
        # Webhooks run in configuration-name order: rk-reinvoke-a first.
        self.k.apply(mwc(
            "rk-reinvoke-a",
            webhook("a-ifneeded.rk.example.com", f"{self.base}/reinvoke-a", ca, "reinv-ifneeded",
                    reinvocationPolicy="IfNeeded"),
            webhook("a-never.rk.example.com", f"{self.base}/reinvoke-a", ca, "reinv-never",
                    reinvocationPolicy="Never"),
        ))
        self.k.apply(mwc("rk-reinvoke-b", webhook("b.rk.example.com", f"{self.base}/reinvoke-b", ca,
                                                  "unused", namespaceSelector=both)))
        out = []
        for ns, want_saw, want_calls in (("rk-reinv-ifneeded", "true", 2), ("rk-reinv-never", "false", 1)):
            name = self.until_labeled(ns, "cm", "rk-b", "true")
            labels = self.labels_of(ns, name)
            calls = self.logic.count("/reinvoke-a", name)
            if labels.get("rk-a-saw-b") != want_saw or calls != want_calls:
                fail(f"{ns}/{name}: rk-a-saw-b={labels.get('rk-a-saw-b')!r} (want {want_saw}), "
                     f"webhook A calls={calls} (want {want_calls})")
            out.append(f"{ns}: A called {calls}x, saw B={want_saw}")
        return "; ".join(out)

    def restart_persistence(self) -> str:
        self.server.stop()
        self.server.start()
        self.k.wait_ready()
        r = self.create_cm("rk-vap", self.cm_name("bad"), "forbidden")
        if r.returncode == 0 or "rk-no-forbidden" not in r.stderr:
            fail(f"persisted policy not enforced on the first request after restart: rc={r.returncode} "
                 f"{r.stderr.strip()}")
        r = self.create_cm("rk-wh", self.cm_name("bad"), "forbidden")
        if r.returncode == 0 or "deny.rk.example.com" not in r.stderr:
            fail(f"persisted webhook not enforced after restart: {r.stderr.strip()}")
        return "policy + webhook enforced on the first request"

    def live_removal(self) -> str:
        self.k.ok("delete", "validatingadmissionpolicybinding", "rk-no-forbidden-binding")
        self.k.ok("delete", "validatingadmissionpolicy", "rk-no-forbidden")
        end = time.monotonic() + LIVE_DEADLINE_S
        while time.monotonic() < end:
            if self.create_cm("rk-vap", self.cm_name("bad"), "forbidden").returncode == 0:
                break
            time.sleep(0.2)
        else:
            fail("policy still enforced after delete")
        self.k.ok("delete", "validatingwebhookconfiguration", "rk-deny")
        end = time.monotonic() + LIVE_DEADLINE_S
        while time.monotonic() < end:
            if self.create_cm("rk-wh", self.cm_name("bad"), "forbidden").returncode == 0:
                return "VAP and webhook unenforced after delete"
            time.sleep(0.2)
        fail("webhook still enforced after delete")
        return ""

    def run_all(self) -> bool:
        self.check("discovery", self.discovery)
        self.check("webhook-defaults-and-validation", self.defaults)
        self.check("vap-enforced-live", self.vap_enforced)
        self.check("vap-invalid-cel-refused", self.vap_invalid_cel)
        self.check("map-enforced-live", self.map_enforced)
        self.check("webhooks-cabundle-trusted", self.webhooks_trusted)
        self.check("webhooks-mtls-client-cert", self.webhooks_mtls)
        self.check("webhooks-cabundle-untrusted", self.webhooks_untrusted)
        self.check("webhooks-timeout", self.webhooks_timeout)
        self.check("webhooks-reinvocation", self.reinvocation)
        self.check("restart-persistence", self.restart_persistence)
        self.check("live-removal", self.live_removal)
        return all(ok for _, ok, _ in self.results)


def resolve_kubectl(explicit: str | None) -> Path:
    if explicit:
        return Path(explicit)
    sys.path.insert(0, str(SKEW_DIR))
    from skewharness import install  # noqa: PLC0415

    return install.resolve(install.default_cache_dir(), "kubectl", KUBECTL_SLOT)


def main_gate(args: argparse.Namespace) -> int:
    binary = Path(args.bin_dir) / "rustkube-server-single"
    if not os.access(binary, os.X_OK):
        print(f"ERROR: {binary} is not an executable release binary", file=sys.stderr)
        return 2
    kubectl_bin = resolve_kubectl(args.kubectl)
    work = Path(args.work_dir) if args.work_dir else Path(tempfile.mkdtemp(prefix="rk-admission-gate-"))
    work.mkdir(parents=True, exist_ok=True)
    ip = args.webhook_ip or primary_ipv4()
    if not usable_webhook_ip(ip):
        print(f"ERROR: webhook IP {ip} is loopback/link-local", file=sys.stderr)
        return 2
    pki = make_pki(work / "pki", ip)
    logic = WebhookLogic()
    server = Server(binary, work, client_cert=pki["client_cert"], client_key=pki["client_key"])
    kubectl = Kubectl(kubectl_bin, server, work / "home")
    (work / "home").mkdir(exist_ok=True)
    ver = run([str(kubectl_bin), "version", "--client", "-o", "json"])
    client_ver = json.loads(ver.stdout or "{}").get("clientVersion", {}).get("gitVersion", "?")
    print(f"==> kubectl {client_ver}  server {binary}  webhook https://{ip}  work {work}", flush=True)
    if client_ver != KUBECTL_VERSION:
        print(f"ERROR: kubectl {client_ver} != pinned {KUBECTL_VERSION}", file=sys.stderr)
        return 2
    ok = False
    interrupted_sig: int | None = None

    def _on_signal(signum: int, _frame) -> None:
        raise _Interrupted(signum)

    prev_term = signal.signal(signal.SIGTERM, _on_signal)
    prev_int = signal.signal(signal.SIGINT, _on_signal)
    try:
        with (
            WebhookServer(ip, pki["cert"], pki["key"], logic) as wh,
            WebhookServer(ip, pki["cert"], pki["key"], logic, client_ca=pki["client_ca"]) as mtls_wh,
        ):
            server.start()
            kubectl.wait_ready()
            gate = Gate(kubectl, server, logic, f"https://{ip}:{wh.port}", f"https://{ip}:{mtls_wh.port}", pki)
            ok = gate.run_all()
    except GateFailure as e:
        print(f"FAIL setup: {e}", flush=True)
    except _Interrupted as e:
        interrupted_sig = e.signum
        print(f"==> interrupted by signal {e.signum}; stopping server and cleaning up", flush=True)
    finally:
        signal.signal(signal.SIGTERM, prev_term)
        signal.signal(signal.SIGINT, prev_int)
        server.stop()
        if not ok and interrupted_sig is None:
            print(f"--- server log tail ({server.log_path}) ---\n{server.tail(60)}", flush=True)
        if (ok or interrupted_sig is not None) and not args.keep_work and not args.work_dir:
            shutil.rmtree(work, ignore_errors=True)
    if interrupted_sig is not None:
        return 128 + interrupted_sig
    print(f"==> admission-policy-webhooks: {'PASS' if ok else 'FAIL'}", flush=True)
    return 0 if ok else 1


# ---------------------------------------------------------------------------
# --self-test
# ---------------------------------------------------------------------------


class SelfTest(unittest.TestCase):
    def review(self, obj: dict, uid: str = "u-1") -> dict:
        return {"apiVersion": "admission.k8s.io/v1", "kind": "AdmissionReview",
                "request": {"uid": uid, "object": obj}}

    def test_webhook_ip_policy(self) -> None:
        for bad in ("127.0.0.1", "::1", "169.254.169.254", "0.0.0.0", "224.0.0.1", "fe80::1", "nope"):
            self.assertFalse(usable_webhook_ip(bad), bad)
        for good in ("10.128.0.5", "192.168.1.2", "2001:db8::1"):
            self.assertTrue(usable_webhook_ip(good), good)

    def test_review_response_echoes_uid_and_denies(self) -> None:
        r = review_response(self.review({}, "abc"), False, message="no")
        self.assertEqual(r["response"]["uid"], "abc")
        self.assertFalse(r["response"]["allowed"])
        self.assertEqual(r["response"]["status"], {"code": 403, "message": "no"})
        self.assertEqual((r["apiVersion"], r["kind"]), ("admission.k8s.io/v1", "AdmissionReview"))

    def test_label_patch_with_and_without_labels(self) -> None:
        for obj in ({"metadata": {}}, {"metadata": {"labels": {"x": "1"}}}):
            out = apply_json_patch_labels(obj, label_patch(obj, "a/b~c", "v"))
            self.assertEqual(out["metadata"]["labels"]["a/b~c"], "v")
        self.assertEqual(
            apply_json_patch_labels({"metadata": {"labels": {"x": "1"}}},
                                    label_patch({"metadata": {"labels": {"x": "1"}}}, "y", "2")),
            {"metadata": {"labels": {"x": "1", "y": "2"}}})

    def test_deny_webhook(self) -> None:
        logic = WebhookLogic()
        bad = logic.handle(
            "/validate-deny",
            self.review({"metadata": {"name": "b", "labels": {"rk-webhook-mutated": "true"}}, "data": {"forbidden": "1"}}),
        )
        unmutated = logic.handle(
            "/validate-deny",
            self.review({"metadata": {"name": "u"}, "data": {"ok": "1"}}),
        )
        ok = logic.handle(
            "/validate-deny",
            self.review({"metadata": {"name": "g", "labels": {"rk-webhook-mutated": "true"}}, "data": {"ok": "1"}}),
        )
        self.assertFalse(bad["response"]["allowed"])
        self.assertFalse(unmutated["response"]["allowed"])
        self.assertIn("missing mutation label", unmutated["response"]["status"]["message"])
        self.assertTrue(ok["response"]["allowed"])
        self.assertEqual(logic.count("/validate-deny"), 3)
        self.assertEqual(logic.count("/validate-deny", "b"), 1)

    def test_reinvocation_simulation(self) -> None:
        """The webhook pair converges like the API server's IfNeeded
        reinvocation: A, B, then A once more."""
        logic = WebhookLogic()

        def call(path: str, obj: dict) -> dict:
            resp = logic.handle(path, self.review(obj))["response"]
            patch = json.loads(base64.b64decode(resp["patch"]))
            return apply_json_patch_labels(obj, patch)

        obj = {"metadata": {"name": "c"}}
        obj = call("/reinvoke-a", obj)
        self.assertEqual(obj["metadata"]["labels"]["rk-a-saw-b"], "false")
        obj = call("/reinvoke-b", obj)
        obj = call("/reinvoke-a", obj)
        self.assertEqual(obj["metadata"]["labels"], {"rk-a-saw-b": "true", "rk-b": "true"})
        self.assertEqual(logic.count("/reinvoke-a", "c"), 2)

    def test_builders(self) -> None:
        w = webhook("x.rk.example.com", "https://10.0.0.1:1/p", "Q0E=", "g", failurePolicy="Ignore")
        self.assertEqual(w["sideEffects"], "None")
        self.assertEqual(w["namespaceSelector"], {"matchLabels": {"rk-gate": "g"}})
        self.assertEqual(w["failurePolicy"], "Ignore")
        p = vap("p", "true", "m")
        self.assertEqual(p["spec"]["matchConstraints"]["resourceRules"][0]["resources"], ["configmaps"])
        self.assertEqual(map_policy("m")["spec"]["reinvocationPolicy"], "Never")
        self.assertEqual(len(RESOURCES), 6)

    def test_gate_failure_is_not_assert(self) -> None:
        with self.assertRaises(GateFailure):
            fail("x")

    @unittest.skipUnless(shutil.which("openssl"), "openssl not installed")
    def test_pki_and_tls_roundtrip(self) -> None:
        """The generated server cert verifies against the trusted CA only."""
        with tempfile.TemporaryDirectory() as d:
            pki = make_pki(Path(d), "127.0.0.1")
            logic = WebhookLogic()
            with WebhookServer("127.0.0.1", pki["cert"], pki["key"], logic) as wh:
                for ca, want_ok in ((pki["trusted"], True), (pki["rogue"], False)):
                    ctx = ssl.create_default_context(cadata=base64.b64decode(ca).decode())
                    before = logic.rejections()
                    try:
                        with socket.create_connection(("127.0.0.1", wh.port), timeout=5) as raw:
                            with ctx.wrap_socket(raw, server_hostname="127.0.0.1"):
                                got_ok = True
                    except ssl.SSLError:
                        got_ok = False
                    self.assertEqual(got_ok, want_ok)
                    if not want_ok:
                        for _ in range(100):
                            if logic.rejections() > before:
                                break
                            time.sleep(0.02)
                        self.assertEqual(logic.rejections(), before + 1)

    @unittest.skipUnless(shutil.which("openssl"), "openssl not installed")
    def test_mtls_webhook_requires_verified_client_cert(self) -> None:
        """An mTLS WebhookServer (ssl.CERT_REQUIRED) rejects missing or rogue
        client certificates and accepts the trusted client identity."""
        with tempfile.TemporaryDirectory() as d:
            pki = make_pki(Path(d), "127.0.0.1")
            logic = WebhookLogic()
            with WebhookServer("127.0.0.1", pki["cert"], pki["key"], logic, client_ca=pki["client_ca"]) as wh:
                ca_pem = base64.b64decode(pki["trusted"]).decode()
                cases = (
                    (None, None, False),
                    (pki["rogue_client_cert"], pki["rogue_client_key"], False),
                    (pki["client_cert"], pki["client_key"], True),
                )
                for cert, key, want_ok in cases:
                    ctx = ssl.create_default_context(cadata=ca_pem)
                    if cert is not None and key is not None:
                        ctx.load_cert_chain(str(cert), str(key))
                    try:
                        with socket.create_connection(("127.0.0.1", wh.port), timeout=5) as raw:
                            with ctx.wrap_socket(raw, server_hostname="127.0.0.1") as tls:
                                body = json.dumps(self.review({"metadata": {"name": "m"}})).encode()
                                tls.sendall(
                                    f"POST /mtls-validate HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                                    f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode()
                                    + body
                                )
                                chunks = []
                                while True:
                                    chunk = tls.recv(4096)
                                    if not chunk:
                                        break
                                    chunks.append(chunk)
                                resp = b"".join(chunks)
                                got_ok = b"200 OK" in resp and b'"allowed": true' in resp
                    except (ssl.SSLError, OSError):
                        got_ok = False
                    self.assertEqual(got_ok, want_ok)
                self.assertEqual(logic.peer_cns("/mtls-validate", "m"), ["rk-apiserver-webhook-client"])


def main(argv: list[str] | None = None) -> int:
    desc = (__doc__ or "Release gate rk-admission-policy-webhooks").splitlines()[0]
    ap = argparse.ArgumentParser(description=desc)
    ap.add_argument("--self-test", action="store_true", help="run the offline harness unit tests")
    ap.add_argument("--bin-dir", default=str(REPO_ROOT / "target" / "release"),
                    help="directory holding the release rustkube-server-single (default: target/release)")
    ap.add_argument("--kubectl", help="kubectl binary (default: pinned v1.37.3 from the skew-harness cache)")
    ap.add_argument("--webhook-ip", help="non-loopback IP for the test webhook (default: primary IPv4)")
    ap.add_argument("--work-dir", help="work directory (kept)")
    ap.add_argument("--keep-work", action="store_true", help="keep the temporary work directory")
    args = ap.parse_args(argv)
    if args.self_test:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(SelfTest)
        res = unittest.TextTestRunner(verbosity=2).run(suite)
        return 0 if res.wasSuccessful() else 1
    return main_gate(args)


if __name__ == "__main__":
    sys.exit(main())
