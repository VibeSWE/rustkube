"""size49 hold webhook: a validating admission webhook that HOLDS matching requests until released.

usage: python3 -I hold.py <bind-ip> <port> <cert.pem> <key.pem> <ctl-dir> <log.jsonl>

A request is held while <ctl-dir>/arm exists and <ctl-dir>/release does not (polled every 50 ms, capped at
HOLD_CAP seconds, below the webhook's timeoutSeconds), then allowed. Every request writes one "held" or "pass"
line when it arrives and one "answered" line (delivered true/false: whether the response reached the
apiserver, i.e. the request was still in flight) when it is answered. GET /healthz -> 200 "ok".
"""
import json
import os
import ssl
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HOLD_CAP = 25.0
LOCK = threading.Lock()


def main():
    bind, port, cert, key, ctl, logp = sys.argv[1:7]

    def log(rec):
        rec["t"] = round(time.time(), 3)
        with LOCK, open(logp, "a", encoding="utf-8") as f:
            f.write(json.dumps(rec, sort_keys=True) + "\n")

    def armed():
        return os.path.exists(os.path.join(ctl, "arm")) and not os.path.exists(os.path.join(ctl, "release"))

    class H(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *_a):
            pass

        def _send(self, code, body, ctype="application/json"):
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            self.wfile.flush()

        def do_GET(self):
            self._send(200, b"ok", "text/plain")

        def do_POST(self):
            n = int(self.headers.get("Content-Length") or 0)
            try:
                rev = json.loads(self.rfile.read(n) or b"{}")
            except ValueError:
                rev = {}
            req = rev.get("request") or {}
            res = req.get("resource") or {}
            ui = req.get("userInfo") or {}
            info = {"uid": req.get("uid", ""), "op": req.get("operation", ""), "resource": res.get("resource", ""),
                    "sub": req.get("subResource", ""), "ns": req.get("namespace", ""), "name": req.get("name", ""),
                    "user": ui.get("username", "")}
            t0 = time.time()
            held = armed()
            log(dict(info, phase="held" if held else "pass"))
            while held and armed() and time.time() - t0 < HOLD_CAP:
                time.sleep(0.05)
            out = {"apiVersion": rev.get("apiVersion", "admission.k8s.io/v1"), "kind": "AdmissionReview",
                   "response": {"uid": req.get("uid", ""), "allowed": True}}
            delivered = True
            try:
                self._send(200, json.dumps(out).encode())
            except OSError:
                delivered = False
            log(dict(info, phase="answered", held_s=round(time.time() - t0, 3), delivered=delivered,
                     capped=held and time.time() - t0 >= HOLD_CAP))

    srv = ThreadingHTTPServer((bind, int(port)), H)
    srv.daemon_threads = True
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    log({"phase": "listening", "bind": bind, "port": int(port)})
    srv.serve_forever()


if __name__ == "__main__":
    main()
