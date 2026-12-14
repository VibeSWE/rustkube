#!/usr/bin/env python3
"""wal-proof write-latency A/B on ONE runner (verification only, never qualifying).

bench.py <out.json> <label>=<rustkube binary> [<label>=<binary> ...]

For every round (ROUNDS, default 3) and every binary, in alternating order, a fresh single-node server
(fake runtime, default durability flags, data dir on the runner disk) takes:
  default-ring  sequential 1 KiB ConfigMap creates (N_SEQ) + 8 concurrent writers (N_CONC creates in all)
  small-ring    --wal-segment-mib=4 --wal-slots=4, sequential 24 KiB creates (N_RING): the ring recycles
                many times, so slot preparation / recycling cost lands inside the measured writes
Per scenario and binary: p50/p99/max over every request of every round, plus the per-round p99s.
"""
import base64
import http.client
import json
import os
import re
import shutil
import ssl
import statistics
import subprocess
import sys
import tempfile
import threading
import time

ROUNDS = int(os.environ.get("ROUNDS", "3"))
N_SEQ = int(os.environ.get("N_SEQ", "2000"))
N_CONC = int(os.environ.get("N_CONC", "4000"))
N_RING = int(os.environ.get("N_RING", "1500"))
PORT = 16443


def kc_parts(path):
    t = open(path).read()
    g = lambda k: base64.b64decode(re.search(k + r":\s*(\S+)", t).group(1))
    return g("certificate-authority-data"), g("client-certificate-data"), g("client-key-data")


class Server:
    def __init__(self, binary, extra):
        self.dir = tempfile.mkdtemp(prefix="rkbench-", dir="/var/tmp")
        self.kc = os.path.join(self.dir, "admin.kubeconfig")
        args = [binary, "server", "--single-node", "--fake-runtime", "--no-metrics", "--no-proxy",
                f"--bind-addr=127.0.0.1:{PORT}", "--advertise-host=127.0.0.1", "--node-name=rkbench",
                f"--data-dir={self.dir}/data", f"--kubeconfig={self.kc}"] + extra
        self.log = open(os.path.join(self.dir, "server.log"), "w")
        self.p = subprocess.Popen(args, stdout=self.log, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL)
        deadline = time.time() + 120
        while time.time() < deadline:
            if self.p.poll() is not None:
                raise SystemExit(f"server exited {self.p.returncode}: {open(self.log.name).read()[-2000:]}")
            if os.path.exists(self.kc):
                try:
                    c = self.conn()
                    c.request("GET", "/readyz")
                    if c.getresponse().status == 200:
                        return
                except OSError:
                    pass
            time.sleep(0.5)
        raise SystemExit("server never ready")

    def conn(self):
        ca, cert, key = kc_parts(self.kc)
        ctx = ssl.create_default_context(cadata=ca.decode())
        cf = os.path.join(self.dir, "c.pem")
        with open(cf, "wb") as f:
            f.write(cert + b"\n" + key)
        ctx.load_cert_chain(cf)
        return http.client.HTTPSConnection("127.0.0.1", PORT, context=ctx, timeout=60)

    def stop(self):
        self.p.terminate()
        try:
            self.p.wait(30)
        except subprocess.TimeoutExpired:
            self.p.kill()
            self.p.wait()
        self.log.close()
        shutil.rmtree(self.dir, ignore_errors=True)


def writes(srv, names, payload, out):
    c = srv.conn()
    for n in names:
        body = json.dumps({"apiVersion": "v1", "kind": "ConfigMap",
                           "metadata": {"name": n, "namespace": "default"}, "binaryData": {"b": payload}})
        t = time.perf_counter()
        c.request("POST", "/api/v1/namespaces/default/configmaps", body, {"Content-Type": "application/json"})
        r = c.getresponse()
        r.read()
        dt = time.perf_counter() - t
        if r.status != 201:
            raise SystemExit(f"create {n}: HTTP {r.status}")
        out.append(dt)


def pct(xs, q):
    xs = sorted(xs)
    return xs[min(len(xs) - 1, int(q * len(xs)))] * 1000 if xs else None


def run(binary):
    res = {}
    s = Server(binary, [])
    try:
        lat = []
        writes(s, [f"seq-{i}" for i in range(N_SEQ)], base64.b64encode(b"x" * 1024).decode(), lat)
        res["default-ring/seq-1KiB"] = lat
        lat, th = [], []
        per = N_CONC // 8
        for w in range(8):
            t = threading.Thread(target=writes, args=(s, [f"c{w}-{i}" for i in range(per)],
                                                     base64.b64encode(b"y" * 1024).decode(), lat))
            t.start()
            th.append(t)
        for t in th:
            t.join()
        res["default-ring/conc8-1KiB"] = lat
    finally:
        s.stop()
    s = Server(binary, ["--wal-segment-mib=4", "--wal-slots=4"])
    try:
        lat = []
        writes(s, [f"ring-{i}" for i in range(N_RING)], base64.b64encode(b"z" * 24576).decode(), lat)
        res["small-ring/seq-24KiB"] = lat
    finally:
        s.stop()
    return res


def main():
    out = sys.argv[1]
    bins = [a.split("=", 1) for a in sys.argv[2:]]
    allr = {label: {} for label, _ in bins}
    rounds = {label: {} for label, _ in bins}
    for r in range(ROUNDS):
        order = bins if r % 2 == 0 else bins[::-1]
        for label, b in order:
            t0 = time.time()
            res = run(b)
            for sc, lat in res.items():
                allr[label].setdefault(sc, []).extend(lat)
                rounds[label].setdefault(sc, []).append(round(pct(lat, 0.99), 3))
            print(f"round {r} {label}: {round(time.time() - t0)} s", flush=True)
    rep = {"rounds": ROUNDS, "scenarios": {}}
    labels = [label for label, _ in bins]
    for sc in allr[labels[0]]:
        row = {}
        for label in labels:
            lat = allr[label][sc]
            row[label] = {"n": len(lat), "p50_ms": round(pct(lat, 0.5), 3), "p99_ms": round(pct(lat, 0.99), 3),
                          "max_ms": round(max(lat) * 1000, 3), "round_p99_ms": rounds[label][sc],
                          "median_round_p99_ms": statistics.median(rounds[label][sc])}
        if len(labels) == 2:
            a, b = (row[labels[0]]["p99_ms"], row[labels[1]]["p99_ms"])
            row["p99_delta_pct"] = round((b - a) / a * 100, 1)
            a, b = (row[labels[0]]["median_round_p99_ms"], row[labels[1]]["median_round_p99_ms"])
            row["median_round_p99_delta_pct"] = round((b - a) / a * 100, 1)
        rep["scenarios"][sc] = row
    json.dump(rep, open(out, "w"), indent=1)
    print(json.dumps(rep, indent=1))


if __name__ == "__main__":
    main()
