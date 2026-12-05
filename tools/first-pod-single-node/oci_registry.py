#!/usr/bin/env python3
"""Hermetic OCI image + read-only OCI Distribution registry for the
`first-pod-single-node` milestone harness (stdlib only, zero internet).

  oci_registry.py build --busybox /usr/bin/busybox --out DIR [--marker TEXT]
      Packs a static busybox into a one-layer OCI image (deterministic tar+gzip,
      OCI config + manifest) stored as content-addressed blobs under DIR.

  oci_registry.py serve --dir DIR --port N [--ready-file F]
      Serves DIR over plain HTTP on 127.0.0.1:N as `rustkube/first-pod:v1`
      (`GET|HEAD /v2/`, `/v2/<name>/manifests/<tag|digest>`,
      `/v2/<name>/blobs/<digest>`), pulled by the kubelet via
      `rustkube-server-single --insecure-registry 127.0.0.1:N`.
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import http.server
import io
import json
import os
import re
import sys
import tarfile
from pathlib import Path

REPO = "rustkube/first-pod"
TAG = "v1"
MT_MANIFEST = "application/vnd.oci.image.manifest.v1+json"
MT_CONFIG = "application/vnd.oci.image.config.v1+json"
MT_LAYER = "application/vnd.oci.image.layer.v1.tar+gzip"
APPLETS = ("sh", "sleep", "httpd", "cat", "ls", "ps", "ip", "hostname", "wget")


def sha256(b: bytes) -> str:
    return "sha256:" + hashlib.sha256(b).hexdigest()


def _add(tf: tarfile.TarFile, name: str, *, data: bytes | None = None, mode: int = 0o755,
         kind: bytes = tarfile.REGTYPE, link: str = "") -> None:
    ti = tarfile.TarInfo(name)
    ti.mtime = 0
    ti.uid = ti.gid = 0
    ti.uname = ti.gname = "root"
    ti.mode = mode
    ti.type = kind
    if kind == tarfile.SYMTYPE:
        ti.linkname = link
    if data is not None:
        ti.size = len(data)
        tf.addfile(ti, io.BytesIO(data))
    else:
        tf.addfile(ti)


def build(busybox: Path, out: Path, marker: str) -> dict:
    bb = busybox.read_bytes()
    if bb[:4] != b"\x7fELF":
        raise SystemExit(f"{busybox} is not an ELF binary")
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.PAX_FORMAT) as tf:
        for d in ("bin", "etc", "tmp", "www", "proc", "dev", "sys"):
            _add(tf, d, kind=tarfile.DIRTYPE, mode=0o1777 if d == "tmp" else 0o755)
        _add(tf, "bin/busybox", data=bb, mode=0o755)
        for a in APPLETS:
            _add(tf, f"bin/{a}", kind=tarfile.SYMTYPE, link="busybox", mode=0o777)
        _add(tf, "www/index.html", data=(marker + "\n").encode(), mode=0o644)
        _add(tf, "etc/passwd", data=b"root:x:0:0:root:/:/bin/sh\n", mode=0o644)
        _add(tf, "etc/group", data=b"root:x:0:\n", mode=0o644)
    layer_tar = raw.getvalue()
    layer_gz = gzip.compress(layer_tar, compresslevel=6, mtime=0)
    config = {
        "architecture": {"x86_64": "amd64", "aarch64": "arm64"}.get(os.uname().machine, "amd64"),
        "os": "linux",
        "config": {
            "Env": ["PATH=/bin"],
            "Entrypoint": ["/bin/busybox"],
            "Cmd": ["httpd", "-f", "-v", "-p", "8080", "-h", "/www"],
            "WorkingDir": "/",
        },
        "rootfs": {"type": "layers", "diff_ids": [sha256(layer_tar)]},
        "history": [{"created_by": "tools/first-pod-single-node/oci_registry.py build"}],
    }
    config_b = json.dumps(config, sort_keys=True, separators=(",", ":")).encode()
    manifest = {
        "schemaVersion": 2,
        "mediaType": MT_MANIFEST,
        "config": {"mediaType": MT_CONFIG, "digest": sha256(config_b), "size": len(config_b)},
        "layers": [{"mediaType": MT_LAYER, "digest": sha256(layer_gz), "size": len(layer_gz)}],
    }
    manifest_b = json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode()
    blobs = out / "blobs"
    blobs.mkdir(parents=True, exist_ok=True)
    for b in (layer_gz, config_b, manifest_b):
        (blobs / sha256(b).split(":", 1)[1]).write_bytes(b)
    index = {"repo": REPO, "tag": TAG, "manifest": sha256(manifest_b)}
    (out / "index.json").write_text(json.dumps(index))
    return index


class Registry(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    root: Path = Path(".")
    index: dict = {}

    def log_message(self, fmt: str, *args: object) -> None:  # noqa: D102
        sys.stderr.write("oci-registry: " + (fmt % args) + "\n")

    def _send(self, code: int, body: bytes, ctype: str, digest: str = "") -> None:
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Docker-Distribution-API-Version", "registry/2.0")
        if digest:
            self.send_header("Docker-Content-Digest", digest)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _blob(self, digest: str) -> bytes | None:
        m = re.fullmatch(r"sha256:([0-9a-f]{64})", digest)
        if not m:
            return None
        p = self.root / "blobs" / m.group(1)
        return p.read_bytes() if p.is_file() else None

    def _not_found(self, code: str) -> None:
        body = json.dumps({"errors": [{"code": code, "message": self.path}]}).encode()
        self._send(404, body, "application/json")

    def do_GET(self) -> None:  # noqa: N802
        path = self.path.split("?", 1)[0]
        if path in ("/v2", "/v2/"):
            self._send(200, b"{}", "application/json")
            return
        m = re.fullmatch(r"/v2/(.+)/(manifests|blobs)/([^/]+)", path)
        if not m or m.group(1) != self.index["repo"]:
            self._not_found("NAME_UNKNOWN")
            return
        kind, ref = m.group(2), m.group(3)
        if kind == "manifests":
            digest = self.index["manifest"] if ref == self.index["tag"] else ref
            body = self._blob(digest) if digest == self.index["manifest"] else None
            if body is None:
                self._not_found("MANIFEST_UNKNOWN")
                return
            self._send(200, body, MT_MANIFEST, digest)
            return
        body = self._blob(ref)
        if body is None:
            self._not_found("BLOB_UNKNOWN")
            return
        self._send(200, body, "application/octet-stream", ref)

    do_HEAD = do_GET


def serve(root: Path, port: int, ready_file: Path | None) -> None:
    Registry.root = root
    Registry.index = json.loads((root / "index.json").read_text())
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", port), Registry)
    if ready_file:
        ready_file.write_text(str(srv.server_address[1]))
    srv.serve_forever()


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("build")
    b.add_argument("--busybox", type=Path, required=True)
    b.add_argument("--out", type=Path, required=True)
    b.add_argument("--marker", default="rustkube-first-pod-ok")
    s = sub.add_parser("serve")
    s.add_argument("--dir", type=Path, required=True)
    s.add_argument("--port", type=int, required=True)
    s.add_argument("--ready-file", type=Path)
    a = ap.parse_args()
    if a.cmd == "build":
        print(json.dumps(build(a.busybox, a.out, a.marker)))
    else:
        serve(a.dir, a.port, a.ready_file)


if __name__ == "__main__":
    main()
