"""Minimal HTTPS client that authenticates exactly like the kubeconfig.

Used for steps kubectl cannot express (custom ``Accept`` headers, ETag
revalidation, gzip, raw pagination). Credentials come from
``kubectl config view --raw --minify --flatten -o json`` so any kubeconfig
kubectl understands with inline/certificate/token credentials works
(K3s, kube-apiserver, RustKube).

Client certificate/key material is written to a 0700 temp dir only for the
duration of ``SSLContext.load_cert_chain`` and unlinked in a ``finally`` block,
so no private key is left on disk even when the run is refused afterwards.
An ``http://`` ``proxy-url`` is honoured with a CONNECT tunnel, like kubectl.
"""

from __future__ import annotations

import base64
import gzip
import http.client
import json
import os
import shutil
import ssl
import subprocess
import tempfile
from pathlib import Path
from urllib.parse import urlsplit

from . import proto
from .engine import Res

KEEP_HEADERS = ("content-type", "content-encoding", "etag", "cache-control", "vary", "warning", "audit-id", "x-kubernetes-pf-flowschema-uid")


PB = "application/vnd.kubernetes.protobuf"
OPENAPI_V2_PB = "application/com.github.proto-openapi.spec.v2"


def load_client_cert(ctx: ssl.SSLContext, cert: bytes, key: bytes, workdir: Path) -> None:
    """``load_cert_chain`` needs files: write them to a private temp dir and
    remove them again whatever happens (success, bad key, interrupt)."""
    d = Path(tempfile.mkdtemp(prefix="creds-", dir=workdir))
    try:
        os.chmod(d, 0o700)
        for name, data in (("c.crt", cert), ("c.key", key)):
            fd = os.open(d / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as f:
                f.write(data)
        ctx.load_cert_chain(str(d / "c.crt"), str(d / "c.key"))
    finally:
        shutil.rmtree(d, ignore_errors=True)


class KubeClient:
    def __init__(self, kubectl: Path, kubeconfig: Path, workdir: Path, env: dict | None = None):
        self.kubectl, self.kubeconfig, self.workdir, self.env = kubectl, kubeconfig, workdir, env
        p = subprocess.run([str(kubectl), f"--kubeconfig={kubeconfig}", "config", "view", "--raw", "--minify", "--flatten", "-o", "json"],
                           capture_output=True, text=True, check=True, env=env, timeout=60)
        cfg = json.loads(p.stdout)
        cluster = cfg["clusters"][0]["cluster"]
        user = (cfg.get("users") or [{"user": {}}])[0].get("user") or {}
        self.context = cfg.get("current-context", "")
        self.server = cluster["server"].rstrip("/")
        u = urlsplit(self.server)
        self.host, self.port, self.prefix = u.hostname, u.port or 443, u.path.rstrip("/")
        self.proxy_url = cluster.get("proxy-url") or ""
        self._proxy: tuple[str, int] | None = None
        if self.proxy_url:
            pu = urlsplit(self.proxy_url)
            if pu.scheme != "http" or not pu.hostname:
                raise SystemExit(f"kubeconfig proxy-url {self.proxy_url!r}: only http:// proxies are supported by the HTTP steps")
            self._proxy = (pu.hostname, pu.port or 80)
        self.ssl = ssl.create_default_context()
        if cluster.get("insecure-skip-tls-verify"):
            self.ssl.check_hostname = False
            self.ssl.verify_mode = ssl.CERT_NONE
        elif cluster.get("certificate-authority-data"):
            self.ssl.load_verify_locations(cadata=base64.b64decode(cluster["certificate-authority-data"]).decode())
        self.headers = {}
        if user.get("client-certificate-data") and user.get("client-key-data"):
            load_client_cert(self.ssl, base64.b64decode(user["client-certificate-data"]), base64.b64decode(user["client-key-data"]), workdir)
        if user.get("token"):
            self.headers["Authorization"] = f"Bearer {user['token']}"
        elif user.get("username"):
            raw = f"{user['username']}:{user.get('password', '')}".encode()
            self.headers["Authorization"] = "Basic " + base64.b64encode(raw).decode()
        if user.get("exec") or user.get("auth-provider"):
            raise SystemExit("exec/auth-provider credentials are not supported by the HTTP steps; use a cert or token kubeconfig")

    def with_kubeconfig(self, kubeconfig: Path) -> KubeClient:
        return KubeClient(self.kubectl, kubeconfig, self.workdir, env=self.env)

    def _conn(self, timeout: float) -> http.client.HTTPSConnection:
        if self._proxy:
            conn = http.client.HTTPSConnection(*self._proxy, context=self.ssl, timeout=timeout)
            conn.set_tunnel(self.host, self.port)
            return conn
        return http.client.HTTPSConnection(self.host, self.port, context=self.ssl, timeout=timeout)

    def request(self, method: str, path: str, headers: dict | None = None, body: bytes | None = None, timeout: float = 30) -> Res:
        conn = self._conn(timeout)
        hdrs = {"User-Agent": "kubectl-skew-harness/1", **self.headers, **(headers or {})}
        if body is not None and "Content-Type" not in hdrs:
            hdrs["Content-Type"] = "application/json"
        conn.request(method, self.prefix + path, body=body, headers=hdrs)
        resp = conn.getresponse()
        raw = resp.read()
        conn.close()
        rh = {k.lower(): v for k, v in resp.getheaders()}
        enc = rh.get("content-encoding", "")
        data_bytes = gzip.decompress(raw) if enc == "gzip" else raw
        ctype = rh.get("content-type", "")
        body_out: object
        if "json" in ctype or ctype.startswith("text/"):
            text = data_bytes.decode("utf-8", "replace")
            try:
                body_out = json.loads(text) if text.strip() else None
            except ValueError:
                from .normalize import parse_json_stream
                try:
                    body_out = {"stream": parse_json_stream(text)}
                except ValueError:
                    body_out = text
        elif data_bytes:
            body_out = decode_binary(ctype, data_bytes)
        else:
            body_out = None
        kept = {k: v for k, v in rh.items() if k in KEEP_HEADERS and k not in ("audit-id", "x-kubernetes-pf-flowschema-uid")}
        if "etag" in kept:
            kept["etag"] = "<etag>"
        data = {"status": resp.status, "headers": kept, "body": body_out}
        # `headers` keeps the raw values for captures (e.g. the real ETag for If-None-Match).
        return Res(0 if 200 <= resp.status < 400 else 1, json.dumps(data), "", data=data, headers=rh, raw=data_bytes)


def decode_binary(ctype: str, data: bytes) -> dict:
    """Protobuf bodies are decoded, not just sniffed: the envelope (``k8s\\0`` +
    runtime.Unknown), the object for known kinds and every watch frame."""
    out: dict = {}
    try:
        if ctype.startswith(PB) and "stream=watch" in ctype:
            # A watch stream starts with a 4-byte frame length, not the k8s\0 magic
            # (each frame carries its own); the length varies with RV digits.
            out["events"] = proto.decode_watch_stream(data)
        elif ctype.startswith(PB):
            out["magic"] = data[:4].hex()
            out["unknown"] = proto.decode_unknown(data)
        elif ctype.startswith(OPENAPI_V2_PB):
            out["openapi"] = proto.openapi_v2_summary(data)
        else:
            out["magic"] = data[:4].hex()
            out["bytes"] = len(data)
    except (proto.ProtoError, ValueError, UnicodeDecodeError) as e:
        out["decodeError"] = f"{type(e).__name__}: {e}"
    return out
