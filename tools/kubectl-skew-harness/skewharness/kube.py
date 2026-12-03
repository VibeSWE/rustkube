"""Minimal HTTPS client that authenticates exactly like the kubeconfig.

Used for steps kubectl cannot express (custom ``Accept`` headers, ETag
revalidation, gzip, raw pagination). Credentials come from
``kubectl config view --raw --minify --flatten -o json`` so any kubeconfig
kubectl understands with inline/certificate/token credentials works
(K3s, kube-apiserver, RustKube).
"""

from __future__ import annotations

import base64
import gzip
import http.client
import json
import os
import ssl
import subprocess
import tempfile
from pathlib import Path
from urllib.parse import urlsplit

from .engine import Res

KEEP_HEADERS = ("content-type", "content-encoding", "etag", "cache-control", "vary", "warning", "audit-id", "x-kubernetes-pf-flowschema-uid")


class KubeClient:
    def __init__(self, kubectl: Path, kubeconfig: Path, workdir: Path):
        self.kubectl, self.kubeconfig, self.workdir = kubectl, kubeconfig, workdir
        p = subprocess.run([str(kubectl), f"--kubeconfig={kubeconfig}", "config", "view", "--raw", "--minify", "--flatten", "-o", "json"],
                           capture_output=True, text=True, check=True)
        cfg = json.loads(p.stdout)
        cluster = cfg["clusters"][0]["cluster"]
        user = (cfg.get("users") or [{"user": {}}])[0].get("user") or {}
        self.context = cfg.get("current-context", "")
        self.server = cluster["server"].rstrip("/")
        u = urlsplit(self.server)
        self.host, self.port, self.prefix = u.hostname, u.port or 443, u.path.rstrip("/")
        self.ssl = ssl.create_default_context()
        if cluster.get("insecure-skip-tls-verify"):
            self.ssl.check_hostname = False
            self.ssl.verify_mode = ssl.CERT_NONE
        elif cluster.get("certificate-authority-data"):
            self.ssl.load_verify_locations(cadata=base64.b64decode(cluster["certificate-authority-data"]).decode())
        self.headers = {}
        if user.get("client-certificate-data") and user.get("client-key-data"):
            d = Path(tempfile.mkdtemp(prefix="creds-", dir=workdir))
            os.chmod(d, 0o700)
            (d / "c.crt").write_bytes(base64.b64decode(user["client-certificate-data"]))
            (d / "c.key").write_bytes(base64.b64decode(user["client-key-data"]))
            self.ssl.load_cert_chain(str(d / "c.crt"), str(d / "c.key"))
        if user.get("token"):
            self.headers["Authorization"] = f"Bearer {user['token']}"
        elif user.get("username"):
            raw = f"{user['username']}:{user.get('password', '')}".encode()
            self.headers["Authorization"] = "Basic " + base64.b64encode(raw).decode()
        if user.get("exec") or user.get("auth-provider"):
            raise SystemExit("exec/auth-provider credentials are not supported by the HTTP steps; use a cert or token kubeconfig")

    def with_kubeconfig(self, kubeconfig: Path) -> "KubeClient":
        return KubeClient(self.kubectl, kubeconfig, self.workdir)

    def request(self, method: str, path: str, headers: dict | None = None, body: bytes | None = None, timeout: float = 30) -> Res:
        conn = http.client.HTTPSConnection(self.host, self.port, context=self.ssl, timeout=timeout)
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
            body_out = {"bytes": len(data_bytes), "magic": data_bytes[:4].hex()}
        else:
            body_out = None
        kept = {k: v for k, v in rh.items() if k in KEEP_HEADERS and k not in ("audit-id", "x-kubernetes-pf-flowschema-uid")}
        if "etag" in kept:
            kept["etag"] = "<etag>"
        data = {"status": resp.status, "headers": kept, "body": body_out}
        # `headers` keeps the raw values for captures (e.g. the real ETag for If-None-Match).
        return Res(0 if 200 <= resp.status < 400 else 1, json.dumps(data), "", data=data, headers=rh)
