#!/usr/bin/env python3
"""Size/speed A/B of rustkube binaries built with different Cargo profiles.

Used by .github/workflows/slim-ab.yml to compare the shipped `release` profile with the
opt-in `release-slim` profile (Cargo.toml). Each binary is booted as a fresh single-node
`rustkube server` (root; own --data-dir; --stop-runtime-on-exit), then driven with a fixed
API workload over keep-alive HTTPS using the kubeconfig the server prints on its `next:`
line. Runs are interleaved and the label order rotates every round, so runner drift hits
every variant alike.

Recorded per run: boot (`next:` line, Node Ready), idle and post-load memory (server Rss/Pss
and the Pss of its whole process tree), and per workload phase the client latency
(p50/p95/p99) plus server CPU time per request (utime+stime delta of the server process;
the steadiest speed signal on a shared runner).

Usage (as root):
  bench.py --bin release=PATH --bin release-slim=PATH [--rounds 3] \
           --out results.json [--summary summary.md]

The first --bin is the baseline the summary's deltas are relative to. Exit 0 when every
run completed, 1 when any run failed (results are still written), 2 on usage errors.
"""

from __future__ import annotations

import argparse
import base64
import http.client
import json
import os
import pathlib
import re
import shutil
import signal
import ssl
import statistics
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse

NEXT_LINE = re.compile(r"^next: export KUBECONFIG=(\S+) && kubectl get nodes$")
CLK_TCK = os.sysconf("SC_CLK_TCK") if hasattr(os, "sysconf") else 100
PROTOBUF = "application/vnd.kubernetes.protobuf"
NS = "slim-ab"


def percentile(samples: list[float], q: float) -> float:
    """Nearest-rank percentile (q in 0..100) of a non-empty sample list."""
    if not samples:
        raise ValueError("percentile of empty sample list")
    s = sorted(samples)
    rank = max(1, -(-len(s) * q // 100))  # ceil(len*q/100), at least 1
    return s[int(min(rank, len(s))) - 1]


def round_order(labels: list[str], rnd: int) -> list[str]:
    """Rotate the label order by the round number (round 0 = as given)."""
    k = rnd % len(labels)
    return labels[k:] + labels[:k]


def parse_bins(specs: list[str]) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    for spec in specs:
        label, sep, path = spec.partition("=")
        if not sep or not label or not path:
            raise ValueError(f"--bin must be LABEL=PATH, got {spec!r}")
        if label in {lbl for lbl, _ in out}:
            raise ValueError(f"duplicate --bin label {label!r}")
        out.append((label, path))
    return out


def client_from_kubeconfig(cfg: dict, workdir: pathlib.Path) -> dict:
    """Connection settings from `kubectl config view --raw -o json` output."""
    ctx_name = cfg.get("current-context")
    ctxs = {c["name"]: c["context"] for c in cfg.get("contexts", [])}
    ctx = ctxs.get(ctx_name) if ctx_name else next(iter(ctxs.values()), None)
    if ctx is None:
        raise ValueError("kubeconfig has no usable context")
    cluster = {c["name"]: c["cluster"] for c in cfg.get("clusters", [])}[ctx["cluster"]]
    user = {u["name"]: u["user"] for u in cfg.get("users", [])}[ctx["user"]]
    url = urllib.parse.urlsplit(cluster["server"])
    out = {"host": url.hostname, "port": url.port or 443, "token": user.get("token")}

    def material(data_key: str, file_key: str, src: dict, name: str) -> str | None:
        if src.get(data_key):
            p = workdir / name
            p.write_bytes(base64.b64decode(src[data_key]))
            return str(p)
        return src.get(file_key)

    out["ca"] = material("certificate-authority-data", "certificate-authority", cluster, "ca.crt")
    out["cert"] = material("client-certificate-data", "client-certificate", user, "client.crt")
    out["key"] = material("client-key-data", "client-key", user, "client.key")
    if not out["token"] and not (out["cert"] and out["key"]):
        raise ValueError("kubeconfig user has neither a token nor a client certificate")
    return out


class Api:
    """One keep-alive HTTPS connection to the API server."""

    def __init__(self, c: dict):
        ctx = ssl.create_default_context(cafile=c["ca"]) if c["ca"] else ssl.create_default_context()
        if c["cert"] and c["key"]:
            ctx.load_cert_chain(c["cert"], c["key"])
        self.c, self.ctx = c, ctx
        self.conn = http.client.HTTPSConnection(c["host"], c["port"], context=ctx, timeout=60)

    def call(self, method: str, path: str, body: dict | None = None,
             accept: str = "application/json", ctype: str = "application/json") -> tuple[int, str, bytes]:
        headers = {"Accept": accept}
        if self.c["token"]:
            headers["Authorization"] = f"Bearer {self.c['token']}"
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            headers["Content-Type"] = ctype
        for attempt in (0, 1):  # one reconnect if the server closed the keep-alive socket
            try:
                self.conn.request(method, path, body=data, headers=headers)
                r = self.conn.getresponse()
                return r.status, r.getheader("Content-Type", ""), r.read()
            except (http.client.HTTPException, ConnectionError):
                self.conn.close()
                if attempt:
                    raise
                self.conn = http.client.HTTPSConnection(self.c["host"], self.c["port"],
                                                        context=self.ctx, timeout=60)
        raise AssertionError("unreachable")


def proc_cpu_secs(pid: int) -> float:
    fields = pathlib.Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
    return (int(fields[11]) + int(fields[12])) / CLK_TCK  # utime, stime


def smaps_kib(pid: int) -> dict[str, int]:
    out: dict[str, int] = {}
    try:
        for line in pathlib.Path(f"/proc/{pid}/smaps_rollup").read_text().splitlines():
            k, _, v = line.partition(":")
            if k in ("Rss", "Pss"):
                out[k.lower()] = int(v.split()[0])
    except (FileNotFoundError, ProcessLookupError, PermissionError):
        pass
    return out


def tree_pids(root: int) -> list[int]:
    children: dict[int, list[int]] = {}
    for p in pathlib.Path("/proc").iterdir():
        if not p.name.isdigit():
            continue
        try:
            ppid = int((p / "stat").read_text().rsplit(")", 1)[1].split()[1])
        except (FileNotFoundError, ProcessLookupError, IndexError, ValueError):
            continue
        children.setdefault(ppid, []).append(int(p.name))
    out, todo = [], [root]
    while todo:
        pid = todo.pop()
        out.append(pid)
        todo.extend(children.get(pid, []))
    return out


def memory(pid: int) -> dict[str, int]:
    own = smaps_kib(pid)
    return {"server_rss_kib": own.get("rss", 0), "server_pss_kib": own.get("pss", 0),
            "tree_pss_kib": sum(smaps_kib(p).get("pss", 0) for p in tree_pids(pid))}


def cm_body(i: int) -> dict:
    return {"apiVersion": "v1", "kind": "ConfigMap",
            "metadata": {"name": f"cm-{i:05d}", "labels": {"app": "slim-ab", "shard": str(i % 16)}},
            "data": {"payload": ("x" * 1000) + str(i)}}


def phase(name: str, pid: int, fn, n: int) -> dict:
    """Run fn() -> list of per-request latencies (seconds); record CPU per request."""
    cpu0, t0 = proc_cpu_secs(pid), time.monotonic()
    lat = fn()
    wall, cpu = time.monotonic() - t0, proc_cpu_secs(pid) - cpu0
    if len(lat) != n:
        raise RuntimeError(f"{name}: {len(lat)} of {n} requests completed")
    return {"n": n, "wall_s": round(wall, 3), "req_per_s": round(n / wall, 1),
            "server_cpu_ms_per_req": round(cpu * 1000 / n, 4),
            "p50_ms": round(percentile(lat, 50) * 1000, 3),
            "p95_ms": round(percentile(lat, 95) * 1000, 3),
            "p99_ms": round(percentile(lat, 99) * 1000, 3)}


def timed(api: Api, method: str, path: str, body=None, accept="application/json",
          ctype="application/json", ok=(200, 201)) -> float:
    t = time.monotonic()
    st, _, data = api.call(method, path, body, accept, ctype)
    dt = time.monotonic() - t
    if st not in ok:
        raise RuntimeError(f"{method} {path} -> {st}: {data[:200]!r}")
    return dt


def workload(c: dict, pid: int, a) -> dict:
    api = Api(c)
    st, _, data = api.call("POST", "/api/v1/namespaces",
                           {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": NS}})
    if st not in (200, 201, 409):
        raise RuntimeError(f"create namespace -> {st}: {data[:200]!r}")
    base = f"/api/v1/namespaces/{NS}/configmaps"
    n, conc, phases = a.creates, a.concurrency, {}

    phases["create_seq"] = phase("create_seq", pid,
                                 lambda: [timed(api, "POST", base, cm_body(i)) for i in range(n)], n)

    def par() -> list[float]:
        lat: list[float] = []
        lock, errs = threading.Lock(), []

        def worker(w: int) -> None:
            mine, wapi = [], Api(c)
            try:
                for i in range(n + w, 2 * n, conc):
                    mine.append(timed(wapi, "POST", base, cm_body(i)))
            except Exception as e:  # noqa: BLE001 - surfaced as a phase failure below
                errs.append(repr(e))
            with lock:
                lat.extend(mine)

        ts = [threading.Thread(target=worker, args=(w,)) for w in range(conc)]
        for t in ts:
            t.start()
        for t in ts:
            t.join()
        if errs:
            raise RuntimeError(f"create_par: {errs[0]}")
        return lat

    phases["create_par"] = phase("create_par", pid, par, n)
    phases["get"] = phase("get", pid,
                          lambda: [timed(api, "GET", f"{base}/cm-{i % n:05d}") for i in range(n)], n)
    patch = {"metadata": {"annotations": {"slim-ab/touched": "1"}}}
    phases["patch"] = phase("patch", pid, lambda: [
        timed(api, "PATCH", f"{base}/cm-{i:05d}", patch, ctype="application/merge-patch+json")
        for i in range(n)], n)
    phases["list_json"] = phase("list_json", pid,
                                lambda: [timed(api, "GET", base) for _ in range(a.lists)], a.lists)
    st, ct, _ = api.call("GET", base, accept=PROTOBUF)
    if st == 200 and ct.startswith(PROTOBUF):
        phases["list_proto"] = phase("list_proto", pid, lambda: [
            timed(api, "GET", base, accept=PROTOBUF) for _ in range(a.lists)], a.lists)
    return phases


def wait_for(pred, deadline: float, step: float = 0.25) -> bool:
    while time.monotonic() < deadline:
        if pred():
            return True
        time.sleep(step)
    return False


def node_ready(kubectl: str, kc: str) -> bool:
    r = subprocess.run([kubectl, "--kubeconfig", kc, "get", "nodes", "-o", "json"],
                       capture_output=True, text=True, timeout=30, check=False)
    if r.returncode != 0:
        return False
    try:
        items = json.loads(r.stdout).get("items", [])
    except json.JSONDecodeError:
        return False
    return any(c.get("type") == "Ready" and c.get("status") == "True"
               for it in items for c in it.get("status", {}).get("conditions", []))


def one_run(label: str, binary: str, rnd: int, a, logdir: pathlib.Path) -> dict:
    run = {"label": label, "round": rnd, "ok": False}
    data_dir = pathlib.Path(tempfile.mkdtemp(prefix=f"rk-slim-ab-{label}-", dir="/var/tmp"))
    work = pathlib.Path(tempfile.mkdtemp(prefix="rk-slim-ab-client-"))
    log = open(logdir / f"{label}-r{rnd}.log", "w")  # noqa: SIM115 - closed in finally
    t0 = time.monotonic()
    srv = subprocess.Popen([binary, "server", "--data-dir", str(data_dir), "--stop-runtime-on-exit",
                            *a.server_arg], stdout=subprocess.PIPE, stderr=log, text=True)
    found: list[str] = []
    t_next: list[float] = []

    def pump() -> None:
        assert srv.stdout is not None
        for line in srv.stdout:
            log.write(line)
            m = NEXT_LINE.match(line.strip())
            if m and not found:
                t_next.append(time.monotonic() - t0)
                found.append(m.group(1))

    threading.Thread(target=pump, daemon=True).start()
    try:
        if not wait_for(lambda: bool(found) or srv.poll() is not None, t0 + a.boot_timeout):
            run["error"] = "server never printed its next: line"
            return run
        if not found:
            run["error"] = f"server exited {srv.returncode} before its next: line"
            return run
        kc = found[0]
        if not wait_for(lambda: node_ready(a.kubectl, kc), t0 + a.boot_timeout):
            run["error"] = "node never became Ready"
            return run
        run["boot_next_s"] = round(t_next[0], 3)
        run["boot_ready_s"] = round(time.monotonic() - t0, 3)
        time.sleep(a.settle)
        run["idle"] = memory(srv.pid)
        cfg = json.loads(subprocess.run([a.kubectl, "--kubeconfig", kc, "config", "view", "--raw",
                                         "-o", "json"], capture_output=True, text=True, check=True,
                                        timeout=30).stdout)
        run["phases"] = workload(client_from_kubeconfig(cfg, work), srv.pid, a)
        run["loaded"] = memory(srv.pid)
        run["ok"] = True
    except Exception as e:  # noqa: BLE001 - recorded per run; the summary marks it failed
        run["error"] = repr(e)
    finally:
        if srv.poll() is None:
            srv.send_signal(signal.SIGTERM)
            try:
                srv.wait(timeout=180)
            except subprocess.TimeoutExpired:
                srv.kill()
                srv.wait()
        log.close()
        shutil.rmtree(work, ignore_errors=True)
        shutil.rmtree(data_dir, ignore_errors=True)
    return run


def median_of(runs: list[dict], getter) -> float | None:
    vals = []
    for r in runs:
        try:
            vals.append(getter(r))
        except (KeyError, TypeError):
            continue
    return statistics.median(vals) if vals else None


METRICS = [
    ("binary MiB", lambda b, r: b["bytes"] / 1048576, False),
    (".text MiB", lambda b, r: (b.get("text_bytes") or 0) / 1048576 or None, False),
    ("boot to Ready s", lambda b, r: r["boot_ready_s"], True),
    ("idle server PSS MiB", lambda b, r: r["idle"]["server_pss_kib"] / 1024, True),
    ("loaded server PSS MiB", lambda b, r: r["loaded"]["server_pss_kib"] / 1024, True),
    ("loaded tree PSS MiB", lambda b, r: r["loaded"]["tree_pss_kib"] / 1024, True),
] + [
    (f"{p} {m}", (lambda p, k: lambda b, r: r["phases"][p][k])(p, k), True)
    for p in ("create_seq", "create_par", "get", "patch", "list_json", "list_proto")
    for m, k in (("CPU ms/req", "server_cpu_ms_per_req"), ("p95 ms", "p95_ms"))
]


def summarize(bins: list[dict], runs: list[dict]) -> str:
    base = bins[0]["label"]
    cols = [b["label"] for b in bins]
    rows = [f"| metric (median of ok runs) | {' | '.join(cols)} |",
            "|---|" + "---|" * len(cols)]
    for name, get, per_run in METRICS:
        vals = {}
        for b in bins:
            ok = [r for r in runs if r["label"] == b["label"] and r["ok"]]
            if per_run:
                vals[b["label"]] = median_of(ok, lambda r, b=b: get(b, r))
            else:
                try:
                    vals[b["label"]] = get(b, None)
                except (KeyError, TypeError):
                    vals[b["label"]] = None
        if all(v is None for v in vals.values()):
            continue
        cells = []
        for lbl in cols:
            v, v0 = vals[lbl], vals[base]
            if v is None:
                cells.append("n/a")
            elif lbl == base or not v0:
                cells.append(f"{v:.3f}")
            else:
                cells.append(f"{v:.3f} ({(v - v0) / v0 * 100:+.1f}%)")
        rows.append(f"| {name} | {' | '.join(cells)} |")
    fails = [r for r in runs if not r["ok"]]
    rows.append("")
    rows.append(f"runs: {len(runs) - len(fails)} ok, {len(fails)} failed; deltas vs `{base}`; "
                "lower is better for every row.")
    rows.extend(f"- FAILED {r['label']} round {r['round']}: {r.get('error')}" for r in fails)
    return "\n".join(rows) + "\n"


def text_bytes(path: str) -> int | None:
    r = subprocess.run(["size", "-A", path], capture_output=True, text=True, check=False)
    for line in r.stdout.splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[0] == ".text":
            return int(parts[1])
    return None


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--bin", action="append", required=True, help="LABEL=PATH (first = baseline)")
    ap.add_argument("--rounds", type=int, default=3)
    ap.add_argument("--creates", type=int, default=1000)
    ap.add_argument("--concurrency", type=int, default=8)
    ap.add_argument("--lists", type=int, default=30)
    ap.add_argument("--settle", type=float, default=15.0)
    ap.add_argument("--boot-timeout", type=float, default=300.0)
    ap.add_argument("--kubectl", default="kubectl")
    ap.add_argument("--server-arg", action="append", default=[],
                    help="extra `rustkube server` flag, repeatable (write as --server-arg=--flag=value)")
    ap.add_argument("--out", required=True)
    ap.add_argument("--summary")
    ap.add_argument("--logdir", default="slim-ab-logs")
    a = ap.parse_args(argv)
    try:
        pairs = parse_bins(a.bin)
    except ValueError as e:
        ap.error(str(e))
    if a.rounds < 1 or a.creates < a.concurrency or a.concurrency < 1 or a.lists < 1:
        ap.error("need rounds >= 1, lists >= 1, creates >= concurrency >= 1")
    if os.geteuid() != 0:
        print("bench.py: rustkube server needs root; run under sudo", file=sys.stderr)
        return 2
    bins = []
    for label, path in pairs:
        if not os.access(path, os.X_OK):
            ap.error(f"{label}: {path} is not an executable file")
        bins.append({"label": label, "path": path, "bytes": os.path.getsize(path),
                     "text_bytes": text_bytes(path)})
    logdir = pathlib.Path(a.logdir)
    logdir.mkdir(parents=True, exist_ok=True)
    runs = []
    labels = [b["label"] for b in bins]
    paths = dict(pairs)
    for rnd in range(a.rounds):
        for label in round_order(labels, rnd):
            print(f"== round {rnd} {label}", flush=True)
            r = one_run(label, paths[label], rnd, a, logdir)
            print(f"   ok={r['ok']} ready={r.get('boot_ready_s')} err={r.get('error', '')}", flush=True)
            runs.append(r)
    summary = summarize(bins, runs)
    pathlib.Path(a.out).write_text(json.dumps({"bins": bins, "runs": runs, "args": vars(a)}, indent=1))
    if a.summary:
        pathlib.Path(a.summary).write_text(summary)
    print(summary)
    return 0 if all(r["ok"] for r in runs) else 1


if __name__ == "__main__":
    sys.exit(main())
