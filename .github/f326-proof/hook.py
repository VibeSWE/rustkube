#!/usr/bin/env python3
"""F-326 admission hooks (one TLS listener).  hook.py <bind-ip> <port> <crt> <key> <log>

/d26 (validating, Node UPDATE): DENY the FIRST non-admin update of each node (the first lifecycle PUT that would carry
     the podCIDR / unreachable taint); every later one is allowed.
/d27 (mutating, Node UPDATE): the FIRST non-admin update of each node that ADDS spec.podCIDR is made a no-op (a JSONPatch
     restoring the stored podCIDR/podCIDRs absence); later ones pass.
Requests from system:masters (the harness admin) always pass untouched. Log: "<epoch> <path> <node> <user> <op> <decision>".
"""
import base64
import json
import ssl
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

BIND, PORT, CRT, KEY, LOGF = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4], sys.argv[5]
LOCK = threading.Lock()
SEEN = {}


def log(line):
    with LOCK, open(LOGF, "a") as f:
        f.write("%.3f %s\n" % (time.time(), line))


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_POST(self):
        review = json.loads(self.rfile.read(int(self.headers.get("Content-Length", "0"))) or b"{}")
        req = review.get("request") or {}
        path = self.path.split("?", 1)[0]
        obj, old = req.get("object") or {}, req.get("oldObject") or {}
        node = (obj.get("metadata") or {}).get("name") or req.get("name") or "?"
        ui = req.get("userInfo") or {}
        user, groups, op = ui.get("username", "?"), ui.get("groups") or [], req.get("operation", "?")
        resp = {"uid": req.get("uid", ""), "allowed": True}
        decision = "pass"
        if "system:masters" in groups:
            decision = "admin-pass"
        elif path == "/d26" and op == "UPDATE":
            with LOCK:
                first = (path, node) not in SEEN
                SEEN[(path, node)] = True
            if first:
                resp = {"uid": req.get("uid", ""), "allowed": False,
                        "status": {"code": 409, "message": "rkf326 d26: first Node update rejected once"}}
                decision = "DENY-first"
        elif path == "/d27" and op == "UPDATE":
            spec, ospec = obj.get("spec") or {}, old.get("spec") or {}
            if spec.get("podCIDR") and not ospec.get("podCIDR"):
                with LOCK:
                    first = (path, node) not in SEEN
                    SEEN[(path, node)] = True
                if first:
                    patch = [{"op": "remove", "path": "/spec/podCIDR"}]
                    if "podCIDRs" in spec:
                        patch.append({"op": "remove", "path": "/spec/podCIDRs"})
                    resp["patchType"] = "JSONPatch"
                    resp["patch"] = base64.b64encode(json.dumps(patch).encode()).decode()
                    decision = "NOOP-first(podCIDR %s removed)" % spec.get("podCIDR")
                else:
                    decision = "pass(podCIDR %s)" % spec.get("podCIDR")
        log("%s %s %s %s %s" % (path, node, user, op, decision))
        body = json.dumps({"apiVersion": review.get("apiVersion", "admission.k8s.io/v1"), "kind": "AdmissionReview",
                           "response": resp}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class S(ThreadingHTTPServer):
    daemon_threads = True


srv = S((BIND, PORT), H)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(CRT, KEY)
srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
log("listening %s:%d" % (BIND, PORT))
srv.serve_forever()
