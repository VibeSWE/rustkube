#!/usr/bin/env python3
"""adm-proof r10: a minimal aggregated API server for APIService v1.rkagg.example.com (namespaced resource "things",
verbs get + list). A thing named slow<ms> answers after <ms> milliseconds; a LIST with labelSelector slow<ms> also waits
<ms>. Every request is logged as one JSON line (path, method, t, held_ms). No client certificate is required.
Usage: agg_backend.py <bind-ip> <port> <cert> <key> <log.jsonl> [<group>]  (whca copy of adm-proof r10; group parameter)"""
import json, re, ssl, sys, time, urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

bind, port, cert, key, logp = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4], sys.argv[5]
GROUP = sys.argv[6] if len(sys.argv) > 6 else "rkagg.example.com"
GV = GROUP + "/v1"
RES = {"kind": "APIResourceList", "apiVersion": "v1", "groupVersion": GV,
       "resources": [{"name": "things", "singularName": "thing", "namespaced": True, "kind": "Thing", "verbs": ["get", "list"]}]}
GROUPOBJ = {"kind": "APIGroup", "apiVersion": "v1", "name": GROUP,
         "versions": [{"groupVersion": GV, "version": "v1"}], "preferredVersion": {"groupVersion": GV, "version": "v1"}}
ITEM = re.compile(r"^/apis/" + re.escape(GROUP) + r"/v1/namespaces/([^/]+)/things(?:/([^/]+))?$")


def thing(ns, name):
    return {"apiVersion": GV, "kind": "Thing", "metadata": {"name": name, "namespace": ns, "resourceVersion": "1"}, "spec": {"k": "v"}}


class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def send_json(self, code, obj):
        b = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        u = urllib.parse.urlparse(self.path); q = urllib.parse.parse_qs(u.query)
        held = 0
        m = ITEM.match(u.path)
        if m and m.group(2) and m.group(2).startswith("slow") and m.group(2)[4:].isdigit():
            held = int(m.group(2)[4:])
        sel = (q.get("labelSelector") or [""])[0]
        if m and not m.group(2) and sel.startswith("slow") and sel[4:].isdigit():
            held = int(sel[4:])
        with open(logp, "a") as f:
            f.write(json.dumps({"method": "GET", "path": u.path, "query": u.query, "t": time.time(), "held_ms": held}, sort_keys=True) + "\n")
        if held:
            time.sleep(held / 1000.0)
        if u.path in ("/healthz", "/readyz", "/livez"):
            b = b"ok"; self.send_response(200); self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b); return
        if u.path == "/apis/" + GV:
            return self.send_json(200, RES)
        if u.path == "/apis/" + GROUP:
            return self.send_json(200, GROUPOBJ)
        if m and m.group(2):
            return self.send_json(200, thing(m.group(1), m.group(2)))
        if m:
            return self.send_json(200, {"apiVersion": GV, "kind": "ThingList", "metadata": {"resourceVersion": "1"},
                                        "items": [thing(m.group(1), "fast")]})
        self.send_json(404, {"kind": "Status", "apiVersion": "v1", "status": "Failure", "reason": "NotFound", "code": 404,
                             "message": "rk-agg: no route for " + u.path})

    def log_message(self, *a):
        pass


srv = ThreadingHTTPServer((bind, port), H)
srv.daemon_threads = True
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(cert, key)
srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
srv.serve_forever()
