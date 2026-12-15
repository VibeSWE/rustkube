#!/usr/bin/env python3
"""adm-proof r10: one HTTP/1.1 request whose body is TRICKLED to the apiserver (a slow client), answering whether the
request deadline counts from HTTP receipt (upstream: 504 at the deadline, body read included).
Usage: trickle.py <kubeconfig.json> <METHOD> <path> <body> <outfile> <tmpdir> <chunks> <interval-seconds>
The headers (with the full Content-Length) go first, then the body in <chunks> pieces <interval> seconds apart. Sending stops
as soon as the server answers. Prints "<status> <elapsed>": elapsed = seconds from the first request byte to the status
line (status 000 when no response arrived). The response body goes to <outfile>; <outfile>.log has the send timeline."""
import base64, http.client, io, json, os, select, socket, ssl, sys, time, urllib.parse

kc, meth, path, body, outp, tmp, chunks, gap = sys.argv[1:9]
chunks, gap = int(chunks), float(gap)
c = json.load(open(kc)); cl = c["clusters"][0]["cluster"]; u = c["users"][0]["user"]
ctx = ssl.create_default_context()
if cl.get("insecure-skip-tls-verify"):
    ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
elif cl.get("certificate-authority-data"):
    ca = os.path.join(tmp, "tr-ca.crt"); open(ca, "wb").write(base64.b64decode(cl["certificate-authority-data"])); ctx.load_verify_locations(ca)
elif cl.get("certificate-authority"):
    ctx.load_verify_locations(cl["certificate-authority"])
if cl.get("tls-server-name"):
    ctx.check_hostname = False
ctx.set_alpn_protocols(["http/1.1"])
hdr = {"Content-Type": "application/json", "Accept": "application/json"}
if u.get("client-certificate-data"):
    cf, kf = os.path.join(tmp, "tr-c.crt"), os.path.join(tmp, "tr-c.key")
    open(cf, "wb").write(base64.b64decode(u["client-certificate-data"])); open(kf, "wb").write(base64.b64decode(u["client-key-data"]))
    os.chmod(kf, 0o600); ctx.load_cert_chain(cf, kf)
elif u.get("client-certificate"):
    ctx.load_cert_chain(u["client-certificate"], u["client-key"])
if u.get("token"):
    hdr["Authorization"] = "Bearer " + u["token"]
p = urllib.parse.urlparse(cl["server"])
raw = socket.create_connection((p.hostname, p.port or 443), timeout=75)
s = ctx.wrap_socket(raw, server_hostname=p.hostname)
data = body.encode()
head = "%s %s HTTP/1.1\r\nHost: %s:%s\r\n" % (meth, path, p.hostname, p.port or 443)
head += "".join("%s: %s\r\n" % kv for kv in hdr.items()) + "Content-Length: %d\r\n\r\n" % len(data)
step = max(1, -(-len(data) // max(1, chunks)))
pieces = [data[i:i + step] for i in range(0, len(data), step)]
log = []
t0 = time.time()
s.sendall(head.encode()); log.append("%.3f headers" % 0.0)

buf = bytearray()

def readable(wait):
    """True once the server sent APPLICATION data (TLS 1.3 session tickets also wake select: drain them, keep going)."""
    end = time.time() + wait
    while True:
        left = end - time.time()
        if not s.pending():
            r, _, _ = select.select([s], [], [], max(0.0, left))
            if not r:
                return bool(buf)
        s.setblocking(False)
        try:
            got = s.recv(65536)
            if not got:
                return True
            buf.extend(got)
        except (ssl.SSLWantReadError, ssl.SSLWantWriteError, BlockingIOError):
            pass
        finally:
            s.setblocking(True)
        if buf:
            return True
        if time.time() >= end:
            return False


class Pre(io.RawIOBase):
    """The socket's stream with the bytes readable() already took in front (for http.client.HTTPResponse)."""
    def readable(self):
        return True

    def readinto(self, b):
        if buf:
            n = min(len(b), len(buf)); b[:n] = buf[:n]; del buf[:n]; return n
        return s.recv_into(b)


class Sock:
    def makefile(self, *_a, **_k):
        return io.BufferedReader(Pre())


answered = False
for i, pc in enumerate(pieces):
    if i and readable(gap):
        answered = True; log.append("%.3f server answered before chunk %d/%d" % (time.time() - t0, i + 1, len(pieces))); break
    try:
        s.sendall(pc); log.append("%.3f chunk %d/%d (%d bytes)" % (time.time() - t0, i + 1, len(pieces), len(pc)))
    except OSError as e:
        log.append("%.3f send failed at chunk %d: %s" % (time.time() - t0, i + 1, e)); break
status, el = "000", time.time() - t0
try:
    s.settimeout(75)
    r = http.client.HTTPResponse(Sock(), method=meth)
    r.begin(); el = time.time() - t0; status = str(r.status)
    try:
        out = r.read()
    except (OSError, http.client.HTTPException) as e:
        out = b""; log.append("%.3f body read failed: %s" % (time.time() - t0, e))
    open(outp, "wb").write(out)
except (OSError, http.client.HTTPException) as e:
    log.append("%.3f no response: %r" % (time.time() - t0, e)); open(outp, "wb").write(b"")
log.append("%.3f status %s (answered mid-body: %s)" % (el, status, answered))
open(outp + ".log", "w").write("\n".join(log) + "\n")
print(status, "%.2f" % el)
