#!/usr/bin/env python3
"""Echo admission webhook for adm-proof: logs every AdmissionReview's request (operation, kind, name, dryRun,
options) as one JSON line and always allows. Usage: echo_webhook.py <port> <cert> <key> <log.jsonl> [<slow-file>]
The apiserver appends ?timeout=<n>s to the URL: the hook name is the path without the query (r4 run 49253939669 logged
"mutating?timeout=10s", so no case matched). r4 races: the FIRST validating review of a name listed in <slow-file> (re-read per request) is held for 6 s; an entry
"<name>@<n>" holds the n-th validating review of that name instead (r5: pause a DELETE in its removal review).
r7p: several "<name>@<n>" entries hold each listed review; every record logs oldObject label rk-seq ("oldSeq").
r7: an entry "<name>!<n>" DENIES (403) the n-th validating review of that name; every record also logs the
oldObject's metadata.finalizers ("oldFinalizers") so a case can see which stored object an admission review got.
r8b: an entry "<name>~<ms>" holds EVERY validating DELETE review of that name for <ms> milliseconds (endless contention).
r9 (R8-02): path /convert answers a CRD ConversionReview (apiVersion set to desiredAPIVersion, nothing else changed); while
the file <slow-file>.conv exists it holds each review for the milliseconds it contains (a slow conversion = a slow LIST).
r10 (R9-06): convert records also log the converted objects' names."""
import json, os, ssl, sys, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

port, cert, key, logp = int(sys.argv[1]), sys.argv[2], sys.argv[3], sys.argv[4]
slowp = sys.argv[5] if len(sys.argv) > 5 else None
held, seen, lock = set(), {}, threading.Lock()

class H(BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
        rev = json.loads(body)
        if self.path.split("?", 1)[0].strip("/") == "convert":
            return self.convert(rev)
        req = rev.get("request", {})
        rec = {"hook": self.path.split("?", 1)[0].strip("/"), "operation": req.get("operation"), "name": req.get("name"),
               "namespace": req.get("namespace"), "dryRun": req.get("dryRun"), "options": req.get("options"),
               "oldUid": ((req.get("oldObject") or {}).get("metadata") or {}).get("uid"), "t": time.time(),
               "oldFinalizers": ((req.get("oldObject") or {}).get("metadata") or {}).get("finalizers"),
               "oldSeq": (((req.get("oldObject") or {}).get("metadata") or {}).get("labels") or {}).get("rk-seq")}
        hold = deny = False
        if slowp and self.path.split("?", 1)[0].strip("/") == "validating" and os.path.exists(slowp):
            want, denyn, every = {}, {}, {}   # want: name -> None (the first review while listed, as in r4) | {n, ...} (the n-th reviews; r7p: several)
            for e in open(slowp).read().split():
                if "~" in e:
                    n, _, k = e.partition("~")
                    if k.isdigit():
                        every[n] = int(k)
                    continue
                if "!" in e:
                    n, _, k = e.partition("!")
                    if k.isdigit():
                        denyn[n] = int(k)
                    continue
                n, _, k = e.partition("@")
                if k.isdigit():
                    if want.get(n, set()) is not None:
                        want[n] = (want.get(n) or set()) | {int(k)}
                else:
                    want[n] = None
            with lock:
                nm = req.get("name")
                seen[nm] = seen.get(nm, 0) + 1
                if nm in want and ((want[nm] is None and nm not in held) or (want[nm] is not None and seen[nm] in want[nm] and (nm, seen[nm]) not in held)):
                    held.add(nm if want[nm] is None else (nm, seen[nm])); hold = True
                deny = denyn.get(nm) == seen[nm]
                hold_ms = every.get(nm) if req.get("operation") == "DELETE" else None
        else:
            hold_ms = None
        rec["held"] = hold or bool(hold_ms)
        rec["denied"] = deny
        if hold:
            time.sleep(6)
        elif hold_ms:
            time.sleep(hold_ms / 1000.0)
        with open(logp, "a") as f:
            f.write(json.dumps(rec, sort_keys=True) + "\n")
        out = json.dumps({"apiVersion": "admission.k8s.io/v1", "kind": "AdmissionReview",
                          "response": {"uid": req.get("uid"), "allowed": not deny} | ({} if not deny else
                                       {"status": {"code": 403, "reason": "Forbidden", "message": "rk-adm r7 deny review %d" % seen.get(req.get("name"), 0)}})}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)

    def convert(self, rev):
        req = rev.get("request", {})
        ms = 0
        if slowp and os.path.exists(slowp + ".conv"):
            try:
                ms = int(open(slowp + ".conv").read().split()[0])
            except (OSError, ValueError, IndexError):
                ms = 0
        objs = req.get("objects") or []
        with open(logp, "a") as f:
            f.write(json.dumps({"hook": "convert", "n": len(objs), "to": req.get("desiredAPIVersion"), "held_ms": ms, "names": [((o.get("metadata") or {}).get("name")) for o in objs], "t": time.time()}, sort_keys=True) + "\n")
        if ms:
            time.sleep(ms / 1000.0)
        out = []
        for o in objs:
            o = dict(o); o["apiVersion"] = req.get("desiredAPIVersion"); out.append(o)
        body = json.dumps({"apiVersion": "apiextensions.k8s.io/v1", "kind": "ConversionReview",
                           "response": {"uid": req.get("uid"), "result": {"status": "Success"}, "convertedObjects": out}}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass

srv = ThreadingHTTPServer((os.environ.get("RK_WH_BIND", "127.0.0.1"), port), H)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(cert, key)
srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
srv.serve_forever()
