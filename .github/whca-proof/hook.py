#!/usr/bin/env python3
"""[WEBHOOK-CA-LEAF] admission webhook server: one TLS listener per certificate kind.

hook.py <bind-ip> <log-file> <port>:<cert>:<key> [<port>:<cert>:<key> ...]

/validate denies every object labelled rkwh-case=<case> with the message "rkwh-deny <case>".
/mutate admits it with a JSONPatch that adds the label rkwh-mutated=<case>.
Every request is logged as "<epoch> <port> <path> <case> <uid>". TLS handshake failures are logged
as "<epoch> <port> tls-error <reason>" (socketserver drops them silently otherwise).
/convert (pair r1) answers a CRD ConversionReview and logs "<epoch> <port> /convert <case> <uid>".
"""
import base64
import json
import ssl
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

BIND, LOGF = sys.argv[1], sys.argv[2]
LOCK = threading.Lock()


def log(line):
    with LOCK, open(LOGF, "a") as f:
        f.write("%.3f %s\n" % (time.time(), line))


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0"))
        review = json.loads(self.rfile.read(n) or b"{}")
        if self.path.split("?", 1)[0] == "/convert":
            return self.convert(review)
        req = review.get("request") or {}
        obj = req.get("object") or {}
        labels = (obj.get("metadata") or {}).get("labels") or {}
        case = labels.get("rkwh-case", "-")
        path = self.path.split("?", 1)[0]
        port = self.server.server_address[1]
        log("%d %s %s %s" % (port, path, case, req.get("uid", "")))
        resp = {"uid": req.get("uid", ""), "allowed": True}
        if case != "-" and path == "/validate":
            resp = {"uid": req.get("uid", ""), "allowed": False,
                    "status": {"code": 403, "message": "rkwh-deny %s" % case}}
        elif case != "-" and path == "/mutate":
            patch = [{"op": "add", "path": "/metadata/labels/rkwh-mutated", "value": case}]
            resp["patchType"] = "JSONPatch"
            resp["patch"] = base64.b64encode(json.dumps(patch).encode()).decode()
        body = json.dumps({"apiVersion": review.get("apiVersion", "admission.k8s.io/v1"),
                           "kind": "AdmissionReview", "response": resp}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


    def convert(self, review):
        """pair r1: a CRD ConversionReview (apiVersion set to desiredAPIVersion); logged as "<port> /convert <case> <uid>"."""
        req = review.get("request") or {}
        objs = req.get("objects") or []
        case = ((objs[0].get("metadata") or {}).get("labels") or {}).get("rkwh-case", "-") if objs else "-"
        log("%d /convert %s %s" % (self.server.server_address[1], case, req.get("uid", "")))
        out = []
        for o in objs:
            o = dict(o); o["apiVersion"] = req.get("desiredAPIVersion"); out.append(o)
        body = json.dumps({"apiVersion": "apiextensions.k8s.io/v1", "kind": "ConversionReview",
                           "response": {"uid": req.get("uid", ""), "result": {"status": "Success"}, "convertedObjects": out}}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class S(ThreadingHTTPServer):
    daemon_threads = True

    def get_request(self):
        sock, addr = self.socket.accept()
        try:
            return self.ctx.wrap_socket(sock, server_side=True), addr
        except (ssl.SSLError, OSError) as e:
            log("%d tls-error %s" % (self.server_address[1], str(e).replace("\n", " ")[:200]))
            sock.close()
            raise


servers = []
for spec in sys.argv[3:]:
    port, crt, key = spec.split(":", 2)
    s = S((BIND, int(port)), H)
    s.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    s.ctx.load_cert_chain(crt, key)
    servers.append(s)
    threading.Thread(target=s.serve_forever, daemon=True).start()
log("listening %s" % " ".join(a.split(":", 1)[0] for a in sys.argv[3:]))
threading.Event().wait()
