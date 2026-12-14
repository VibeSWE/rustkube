#!/usr/bin/env python3
"""Echo admission webhook for adm-proof: logs every AdmissionReview's request (operation, kind, name, dryRun,
options) as one JSON line and always allows. Usage: echo_webhook.py <port> <cert> <key> <log.jsonl> [<slow-file>]
The apiserver appends ?timeout=<n>s to the URL: the hook name is the path without the query (r4 run 49253939669 logged
"mutating?timeout=10s", so no case matched). r4 races: the FIRST validating review of a name listed in <slow-file> (re-read per request) is held for 6 s."""
import json, os, ssl, sys, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

port, cert, key, logp = int(sys.argv[1]), sys.argv[2], sys.argv[3], sys.argv[4]
slowp = sys.argv[5] if len(sys.argv) > 5 else None
held, lock = set(), threading.Lock()

class H(BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
        rev = json.loads(body)
        req = rev.get("request", {})
        rec = {"hook": self.path.split("?", 1)[0].strip("/"), "operation": req.get("operation"), "name": req.get("name"),
               "namespace": req.get("namespace"), "dryRun": req.get("dryRun"), "options": req.get("options"),
               "oldUid": ((req.get("oldObject") or {}).get("metadata") or {}).get("uid"), "t": time.time()}
        hold = False
        if slowp and self.path.split("?", 1)[0].strip("/") == "validating" and os.path.exists(slowp):
            names = set(open(slowp).read().split())
            with lock:
                if req.get("name") in names and req.get("name") not in held:
                    held.add(req.get("name")); hold = True
        rec["held"] = hold
        if hold:
            time.sleep(6)
        with open(logp, "a") as f:
            f.write(json.dumps(rec, sort_keys=True) + "\n")
        out = json.dumps({"apiVersion": "admission.k8s.io/v1", "kind": "AdmissionReview",
                          "response": {"uid": req.get("uid"), "allowed": True}}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)

    def log_message(self, *a):
        pass

srv = ThreadingHTTPServer((os.environ.get("RK_WH_BIND", "127.0.0.1"), port), H)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(cert, key)
srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
srv.serve_forever()
