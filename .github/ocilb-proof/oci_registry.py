#!/usr/bin/env python3
"""oci_registry.py <port> <store-dir> <log-file> [<blob-redirect-base>]: a read-only plain-HTTP OCI distribution registry on
127.0.0.1:<port> (GET/HEAD /v2/, /v2/<repo>/manifests/<tag|digest>, /v2/<repo>/blobs/<digest>), serving <store-dir> as
written by make_store(): manifests/<tag> (+ manifests/<tag>.type), blobs/<hex>. With <blob-redirect-base> (for example
http://127.0.0.1:5006) every blob GET/HEAD answers 307 to <base>/v2/<repo>/blobs/<digest>. Every request (including a
malformed one, such as a TLS ClientHello on this plain port) is logged as "<epoch> <client> <request line> <status>".

  oci_registry.py make <skopeo-oci-dir> <store-dir> <tag>=<variant>...   (variant "" = the image as copied; another
      value adds the config label rk.variant=<variant>: a new config blob, so a cached node must fetch it again)
"""
import hashlib, json, os, re, sys, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


def make_store(src, dst, specs):
    idx = json.load(open(os.path.join(src, "index.json")))
    mdesc = idx["manifests"][0]
    blob = lambda d: open(os.path.join(src, "blobs", "sha256", d.split(":", 1)[1]), "rb").read()
    manifest = json.loads(blob(mdesc["digest"]))
    os.makedirs(os.path.join(dst, "manifests"), exist_ok=True); os.makedirs(os.path.join(dst, "blobs"), exist_ok=True)
    for d in [manifest["config"]["digest"]] + [l["digest"] for l in manifest["layers"]]:
        open(os.path.join(dst, "blobs", d.split(":", 1)[1]), "wb").write(blob(d))
    for spec in specs:
        tag, variant = spec.split("=", 1)
        m = json.loads(json.dumps(manifest))
        if variant:
            cfg = json.loads(blob(manifest["config"]["digest"]))
            cfg.setdefault("config", {}).setdefault("Labels", {})
            cfg["config"]["Labels"] = dict(cfg["config"]["Labels"] or {}, **{"rk.variant": variant})
            cb = json.dumps(cfg, separators=(",", ":")).encode()
            ch = hashlib.sha256(cb).hexdigest()
            open(os.path.join(dst, "blobs", ch), "wb").write(cb)
            m["config"]["digest"], m["config"]["size"] = "sha256:" + ch, len(cb)
        mb = json.dumps(m, separators=(",", ":")).encode()
        mt = m.get("mediaType") or mdesc.get("mediaType") or "application/vnd.oci.image.manifest.v1+json"
        for name in (tag, "sha256:" + hashlib.sha256(mb).hexdigest()):
            open(os.path.join(dst, "manifests", name), "wb").write(mb)
            open(os.path.join(dst, "manifests", name + ".type"), "w").write(mt)
        print(tag, "sha256:" + hashlib.sha256(mb).hexdigest(), m["config"]["digest"])


class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    store = logf = redirect = None

    def log_message(self, fmt, *args):  # every access line and every error (bad request = maybe a TLS hello)
        with open(H.logf, "a") as f:
            hd = getattr(self, "headers", None)
            ua = (hd.get("User-Agent") or "-") if hd is not None else "-"
            f.write("%.3f %s %s ua=%s\n" % (time.time(), self.client_address[0], (fmt % args).replace("\n", " ")[:300],
                                              ua.replace(" ", "_")[:80]))

    def send(self, code, body=b"", headers=()):
        self.send_response(code)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Docker-Distribution-API-Version", "registry/2.0")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_GET(self):
        p = self.path.split("?", 1)[0]
        if p in ("/v2", "/v2/"):
            return self.send(200, b"{}", [("Content-Type", "application/json")])
        m = re.fullmatch(r"/v2/(.+)/(manifests|blobs)/([A-Za-z0-9_.:-]+)", p)
        if not m:
            return self.send(404, b'{"errors":[{"code":"NAME_UNKNOWN"}]}', [("Content-Type", "application/json")])
        repo, kind, ref = m.groups()
        if kind == "manifests":
            f = os.path.join(H.store, "manifests", ref)
            if not os.path.isfile(f):
                return self.send(404, b'{"errors":[{"code":"MANIFEST_UNKNOWN"}]}', [("Content-Type", "application/json")])
            b = open(f, "rb").read()
            return self.send(200, b, [("Content-Type", open(f + ".type").read().strip()),
                                      ("Docker-Content-Digest", "sha256:" + hashlib.sha256(b).hexdigest())])
        if H.redirect:
            return self.send(307, b"", [("Location", "%s/v2/%s/blobs/%s" % (H.redirect, repo, ref))])
        f = os.path.join(H.store, "blobs", ref.split(":", 1)[-1])
        if not os.path.isfile(f):
            return self.send(404, b'{"errors":[{"code":"BLOB_UNKNOWN"}]}', [("Content-Type", "application/json")])
        b = open(f, "rb").read()
        return self.send(200, b, [("Content-Type", "application/octet-stream"), ("Docker-Content-Digest", ref)])

    do_HEAD = do_GET


if __name__ == "__main__":
    if sys.argv[1] == "make":
        make_store(sys.argv[2], sys.argv[3], sys.argv[4:]); sys.exit(0)
    H.store, H.logf = sys.argv[2], sys.argv[3]
    H.redirect = sys.argv[4] if len(sys.argv) > 4 else None
    srv = ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), H)
    H.log_message(type("x", (), {"client_address": ("-",)})(), "serving %s redirect=%s", sys.argv[1], H.redirect)
    srv.serve_forever()
