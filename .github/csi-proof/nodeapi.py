#!/usr/bin/env python3
"""nodeapi.py <kubeconfig> <cmd> ...   (F-321 r10 csi-topo legs: direct API calls with ms timing kubectl cannot give)

  seq <node> <delay-ms> <patch1-json> <patch2-json>
      two merge PATCHes of the Node over one kept-alive connection, <delay-ms> apart; prints
      "<t1> <status1> <rv1> <t2> <status2> <rv2>"
  bump <node> <seconds> <max-per-second>
      merge-PATCHes the annotation rkcsi.example.com/bump=<n> as fast as allowed for <seconds> (Node write contention);
      prints "<writes> <errors>"
  watch <node|csinode> <name> <driver> <out-file> <seconds>
      GET then watch from that resourceVersion; one line per event: "<epoch> <resourceVersion> <type> <value>", value =
      the driver's nodeid annotation entry (node) or its CSINode nodeID (csinode); "-" absent, "UNPARSABLE" for an
      annotation that is not JSON, "DELETED" for a deleted object
The credentials come from `kubectl config view --raw --minify` (client certificate, or a bearer token).
"""
import base64, http.client, json, os, ssl, subprocess, sys, tempfile, time, urllib.parse

KEY = "csi.volume.kubernetes.io/nodeid"


class Api:
    def __init__(self, kubeconfig):
        cfg = json.loads(subprocess.check_output(
            ["kubectl", "--kubeconfig", kubeconfig, "config", "view", "--raw", "--minify", "-o", "json"]))
        cl = cfg["clusters"][0]["cluster"]; us = cfg["users"][0]["user"]
        u = urllib.parse.urlsplit(cl["server"])
        self.host, self.port, self.tls = u.hostname, u.port or (443 if u.scheme == "https" else 80), u.scheme == "https"
        self.headers = {"Accept": "application/json"}
        self.tmp = tempfile.mkdtemp(prefix="rkna-")
        self.ctx = None
        if self.tls:
            self.ctx = ssl.create_default_context()
            if cl.get("certificate-authority-data"):
                self.ctx.load_verify_locations(cadata=base64.b64decode(cl["certificate-authority-data"]).decode())
            elif cl.get("certificate-authority"):
                self.ctx.load_verify_locations(cafile=cl["certificate-authority"])
            if cl.get("insecure-skip-tls-verify"):
                self.ctx.check_hostname = False; self.ctx.verify_mode = ssl.CERT_NONE
            cert, key = us.get("client-certificate"), us.get("client-key")
            if us.get("client-certificate-data"):
                cert = self._file("c.pem", us["client-certificate-data"]); key = self._file("k.pem", us["client-key-data"])
            if cert:
                self.ctx.load_cert_chain(cert, key)
        if us.get("token"):
            self.headers["Authorization"] = "Bearer " + us["token"]
        self.conn = None

    def _file(self, name, data):
        p = os.path.join(self.tmp, name)
        fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(base64.b64decode(data))
        return p

    def new_conn(self, timeout=20):
        if self.tls:
            return http.client.HTTPSConnection(self.host, self.port, context=self.ctx, timeout=timeout)
        return http.client.HTTPConnection(self.host, self.port, timeout=timeout)

    def request(self, method, path, body=None, ctype=None):
        for attempt in (0, 1):
            if self.conn is None:
                self.conn = self.new_conn()
            h = dict(self.headers)
            if ctype:
                h["Content-Type"] = ctype
            try:
                self.conn.request(method, path, body=body, headers=h)
                r = self.conn.getresponse(); data = r.read()
                return r.status, data
            except (http.client.HTTPException, OSError):
                self.conn = None
                if attempt:
                    raise

    def patch_node(self, node, patch):
        st, data = self.request("PATCH", "/api/v1/nodes/" + urllib.parse.quote(node), json.dumps(patch).encode(),
                                "application/merge-patch+json")
        try:
            rv = json.loads(data)["metadata"]["resourceVersion"] if st == 200 else "-"
        except (ValueError, KeyError):
            rv = "-"
        return st, rv

    def close(self):
        for n in ("c.pem", "k.pem"):
            p = os.path.join(self.tmp, n)
            if os.path.exists(p):
                os.unlink(p)
        os.rmdir(self.tmp)


def value(kind, obj, driver):
    if kind == "node":
        s = ((obj.get("metadata") or {}).get("annotations") or {}).get(KEY)
        if s is None:
            return "-"
        try:
            return str(json.loads(s).get(driver, "-")) if s.strip() else "-"
        except (ValueError, AttributeError):
            return "UNPARSABLE"
    for d in (obj.get("spec") or {}).get("drivers") or []:
        if d.get("name") == driver:
            return d.get("nodeID") or "?"
    return "-"


def watch(api, kind, name, driver, out, seconds):
    base = "/api/v1/nodes" if kind == "node" else "/apis/storage.k8s.io/v1/csinodes"
    end = time.time() + seconds
    with open(out, "a") as f:
        st, data = api.request("GET", base + "/" + urllib.parse.quote(name))
        rv = ""
        if st == 200:
            obj = json.loads(data); rv = obj["metadata"]["resourceVersion"]
            f.write("%.3f %s INIT %s\n" % (time.time(), rv, value(kind, obj, driver)))
        else:
            f.write("%.3f - INIT %s\n" % (time.time(), "DELETED" if st == 404 else "GET-%d" % st))
        f.flush()
        sel = urllib.parse.quote("metadata.name=" + name)
        while time.time() < end:
            q = "%s?watch=true&fieldSelector=%s&timeoutSeconds=%d" % (base, sel, max(1, int(end - time.time())))
            if rv:
                q += "&resourceVersion=" + rv
            c = api.new_conn(timeout=max(5, end - time.time() + 5))
            try:
                c.request("GET", q, headers=api.headers); r = c.getresponse()
                if r.status != 200:
                    f.write("%.3f - WATCH-HTTP-%d -\n" % (time.time(), r.status)); f.flush(); time.sleep(0.5); rv = ""; continue
                while True:
                    line = r.readline()
                    if not line:
                        break
                    try:
                        ev = json.loads(line)
                    except ValueError:
                        continue
                    obj = ev.get("object") or {}
                    if ev.get("type") == "ERROR":
                        f.write("%.3f - ERROR %s\n" % (time.time(), str(obj.get("message", ""))[:80].replace(" ", "_"))); f.flush()
                        rv = ""; break
                    if (obj.get("metadata") or {}).get("name") != name:
                        continue
                    rv = obj["metadata"].get("resourceVersion", rv)
                    v = "DELETED" if ev.get("type") == "DELETED" else value(kind, obj, driver)
                    f.write("%.3f %s %s %s\n" % (time.time(), rv, ev.get("type"), v)); f.flush()
            except (http.client.HTTPException, OSError) as e:
                f.write("%.3f - WATCH-EXC %s\n" % (time.time(), type(e).__name__)); f.flush(); time.sleep(0.5)
            finally:
                c.close()


def main():
    api = Api(sys.argv[1]); cmd = sys.argv[2]; a = sys.argv[3:]
    try:
        if cmd == "seq":
            node, delay = a[0], float(a[1]) / 1000.0
            p1, p2 = json.loads(a[2]), json.loads(a[3])
            api.request("GET", "/api/v1/nodes/" + urllib.parse.quote(node))   # warm the connection
            t1 = time.time(); s1, r1 = api.patch_node(node, p1)
            if delay > 0:
                time.sleep(delay)
            t2 = time.time(); s2, r2 = api.patch_node(node, p2)
            print("%.4f %d %s %.4f %d %s" % (t1, s1, r1, t2, s2, r2))
        elif cmd == "bump":
            node, secs, rate = a[0], float(a[1]), float(a[2])
            end = time.time() + secs; n = err = 0; gap = 1.0 / rate
            while time.time() < end:
                t = time.time(); n += 1
                try:
                    s, _ = api.patch_node(node, {"metadata": {"annotations": {"rkcsi.example.com/bump": str(n)}}})
                    err += s != 200
                except (http.client.HTTPException, OSError):
                    err += 1
                left = gap - (time.time() - t)
                if left > 0:
                    time.sleep(left)
            print(n, err)
        elif cmd == "watch":
            watch(api, a[0], a[1], a[2], a[3], float(a[4]))
        else:
            sys.exit("unknown command " + cmd)
    finally:
        api.close()


if __name__ == "__main__":
    main()
