#!/usr/bin/env python3
"""Load test for the RustKube apiserver.

Boots ONE real `rustkube-server-single server --ha-cluster --disable-agent`
(single Raft voter, loopback, admin mTLS from `ha-pki`) and drives a closed-loop
mixed workload from N threads:

    create ConfigMap -> get -> update (resourceVersion) -> list (label selector)
    -> delete

Reports throughput, error rate and per-verb latency percentiles as JSON, then
tears the server down with SIGTERM. Exit 0 only when the server stayed alive,
the workload did real work and the error rate stayed within the budget.

    load_test.py --bin-dir target/release --duration 30 --concurrency 8
    load_test.py --self-test

This is an iteration harness, not a release gate: it writes no RC evidence.
"""
from __future__ import annotations

import argparse
import http.client
import importlib.util
import json
import math
import os
import pathlib
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any

HERE = pathlib.Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[1]

_ha_spec = importlib.util.spec_from_file_location("server_ha_gate", REPO_ROOT / "tools" / "server-ha" / "test_server_ha.py")
if _ha_spec is None or _ha_spec.loader is None:  # pragma: no cover
    raise ImportError("cannot load tools/server-ha/test_server_ha.py")
ha = importlib.util.module_from_spec(_ha_spec)
sys.modules["server_ha_gate"] = ha
_ha_spec.loader.exec_module(ha)

GateError = ha.GateError
check = ha.check
free_port = ha.free_port
https_request = ha.https_request
build_ssl_context = ha.build_ssl_context
terminate_pgroup = ha.terminate_pgroup
resolve_server_binary = ha.resolve_server_binary

NAMESPACE = "default"
LABEL = "rk-load-test"
VERBS = ("create", "get", "update", "list", "delete")


# --------------------------------------------------------------------------
# statistics


def percentile(sorted_values: list[float], q: float) -> float:
    """Nearest-rank percentile (q in [0, 1]); 0.0 for an empty sample."""
    if not sorted_values:
        return 0.0
    rank = max(1, math.ceil(q * len(sorted_values)))
    return sorted_values[min(rank, len(sorted_values)) - 1]


def latency_summary(samples: list[float]) -> dict[str, Any]:
    """Milliseconds, nearest-rank percentiles."""
    if not samples:
        return {"count": 0, "p50": 0.0, "p95": 0.0, "p99": 0.0, "max": 0.0, "mean": 0.0}
    ordered = sorted(samples)
    return {
        "count": len(ordered),
        "p50": round(percentile(ordered, 0.50) * 1000, 3),
        "p95": round(percentile(ordered, 0.95) * 1000, 3),
        "p99": round(percentile(ordered, 0.99) * 1000, 3),
        "max": round(ordered[-1] * 1000, 3),
        "mean": round(sum(ordered) / len(ordered) * 1000, 3),
    }


class Samples:
    """Thread-safe per-verb latency samples and error counts."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._lat: dict[str, list[float]] = {v: [] for v in VERBS}
        self._errors: dict[str, int] = {v: 0 for v in VERBS}
        self._status: dict[str, int] = {}

    def record(self, verb: str, seconds: float, status: int | None) -> None:
        with self._lock:
            self._lat[verb].append(seconds)
            if status is None or status >= 400:
                self._errors[verb] += 1
            if status is not None:
                key = str(status)
                self._status[key] = self._status.get(key, 0) + 1

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            lat = {v: list(s) for v, s in self._lat.items()}
            errors = dict(self._errors)
            status = dict(self._status)
        per_verb = {v: latency_summary(lat[v]) for v in VERBS}
        total = sum(len(s) for s in lat.values())
        failed = sum(errors.values())
        return {
            "ops": total,
            "errors": failed,
            "error_rate": round(failed / total, 6) if total else 1.0,
            "per_verb": per_verb,
            "status_codes": dict(sorted(status.items())),
        }


# --------------------------------------------------------------------------
# client


class Client:
    """Keep-alive HTTPS client for one worker thread (reconnects once)."""

    def __init__(self, host: str, port: int, ctx: ssl.SSLContext) -> None:
        self.host = host
        self.port = port
        self.ctx = ctx
        self.conn: http.client.HTTPSConnection | None = None

    def close(self) -> None:
        if self.conn is not None:
            try:
                self.conn.close()
            except OSError:
                pass
            self.conn = None

    def request(self, method: str, path: str, body: str | None = None) -> tuple[int, bytes, float]:
        """Returns (status, body, seconds). Raises on a transport failure after one retry."""
        last: Exception | None = None
        for attempt in (0, 1):
            started = time.perf_counter()
            try:
                if self.conn is None:
                    self.conn = http.client.HTTPSConnection(self.host, self.port, context=self.ctx, timeout=10.0)
                headers = {"Accept": "application/json"}
                if body is not None:
                    headers["Content-Type"] = "application/json"
                self.conn.request(method, path, body=body, headers=headers)
                resp = self.conn.getresponse()
                raw = resp.read()
                return resp.status, raw, time.perf_counter() - started
            except (ConnectionError, http.client.HTTPException, OSError) as exc:
                last = exc
                self.close()
                if attempt:
                    break
        raise last if last is not None else RuntimeError("request failed")


# --------------------------------------------------------------------------
# workload


def worker(
    worker_id: int,
    host: str,
    port: int,
    ctx: ssl.SSLContext,
    stop: threading.Event,
    samples: Samples,
    list_every: int,
) -> None:
    client = Client(host, port, ctx)
    base = f"/api/v1/namespaces/{NAMESPACE}/configmaps"

    def do(verb: str, method: str, path: str, body: str | None = None) -> tuple[int | None, bytes]:
        try:
            status, raw, secs = client.request(method, path, body)
            samples.record(verb, secs, status)
            return status, raw
        except Exception:  # noqa: BLE001 - a transport failure is an error sample
            samples.record(verb, 0.0, None)
            return None, b""

    i = 0
    try:
        while not stop.is_set():
            name = f"lt-{worker_id}-{i}"
            path = f"{base}/{name}"
            body = json.dumps({
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": {"name": name, "namespace": NAMESPACE, "labels": {LABEL: "1"}},
                "data": {"worker": str(worker_id), "iteration": str(i)},
            })
            do("create", "POST", base, body)

            status, raw = do("get", "GET", path)
            if status == 200:
                obj = json.loads(raw)
                rv = obj.get("metadata", {}).get("resourceVersion")
                obj["data"]["iteration"] = f"{i}-updated"
                if rv:
                    obj["metadata"]["resourceVersion"] = rv
                do("update", "PUT", path, json.dumps(obj))

            if i % list_every == 0:
                do("list", "GET", f"{base}?labelSelector={LABEL}%3D1&limit=200")

            do("delete", "DELETE", path)
            i += 1
    finally:
        client.close()


def cleanup(ctx: ssl.SSLContext, host: str, port: int) -> int:
    """Best-effort delete of the ConfigMaps this run created."""
    client = Client(host, port, ctx)
    removed = 0
    try:
        status, raw, _ = client.request("GET", f"/api/v1/namespaces/{NAMESPACE}/configmaps?labelSelector={LABEL}%3D1&limit=500")
        if status != 200:
            return 0
        for item in json.loads(raw).get("items", []):
            name = item.get("metadata", {}).get("name")
            if name:
                status, _, _ = client.request("DELETE", f"/api/v1/namespaces/{NAMESPACE}/configmaps/{name}")
                removed += status < 400
    except Exception:  # noqa: BLE001
        pass
    finally:
        client.close()
    return removed


# --------------------------------------------------------------------------
# server lifecycle


def wait_ready(port: int, ctx: ssl.SSLContext, proc: subprocess.Popen[bytes], timeout: float = 30.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise GateError(f"server exited early with {proc.returncode}")
        try:
            status, _, raw = https_request(port, "GET", "/readyz", ctx, timeout=2.0)
            if status == 200:
                return
        except OSError:
            pass
        time.sleep(0.1)
    raise GateError(f"server did not become ready on 127.0.0.1:{port} within {timeout}s")


def run_live(args: argparse.Namespace) -> dict[str, Any]:
    binary = resolve_server_binary(args.bin_dir)
    report: dict[str, Any] = {
        "gate": "load-test",
        "ok": False,
        "binary": str(binary),
        "duration_s": args.duration,
        "concurrency": args.concurrency,
        "checks": {},
        "metrics": {},
    }
    with tempfile.TemporaryDirectory(prefix="rk-load-test-") as tmp:
        root = pathlib.Path(tmp)
        pki_dir = root / "pki"
        kms_key = root / "kms.key"
        kms_key.write_bytes(os.urandom(32))
        os.chmod(kms_key, 0o600)
        pki = subprocess.run([str(binary), "ha-pki", "--out", str(pki_dir), "--voters", "1"], capture_output=True, text=True, check=False)
        check(pki.returncode == 0, f"ha-pki failed: {pki.stderr}")

        api_port = free_port()
        raft_port = free_port()
        log_path = root / "server.log"
        argv = [
            str(binary), "server", "--ha-cluster", "--disable-agent", "--no-metrics",
            "--wal-fdatasync", "--allow-volatile-wal",
            "--node-id", "1", "--node-name", "load-1",
            "--initial-cluster", f"1=127.0.0.1:{raft_port}",
            "--bind-addr", f"127.0.0.1:{api_port}",
            "--data-dir", str(root / "data"), "--pki-dir", str(pki_dir), "--kms-key-file", str(kms_key),
        ]
        with open(log_path, "wb") as log:
            proc = subprocess.Popen(argv, stdout=log, stderr=subprocess.STDOUT, start_new_session=True)
        ctx = build_ssl_context(pki_dir)
        shutdown: dict[str, Any] = {}
        try:
            try:
                wait_ready(api_port, ctx, proc)
            except GateError as exc:
                report["error"] = str(exc)
                report["server_log_tail"] = log_path.read_text(errors="replace")[-4000:]
                return report
            report["checks"]["ready"] = True

            samples = Samples()
            stop = threading.Event()
            threads = [
                threading.Thread(
                    target=worker,
                    args=(i, "127.0.0.1", api_port, ctx, stop, samples, args.list_every),
                    name=f"load-{i}",
                    daemon=True,
                )
                for i in range(args.concurrency)
            ]
            started = time.monotonic()
            for t in threads:
                t.start()
            time.sleep(args.duration)
            stop.set()
            for t in threads:
                t.join(timeout=15.0)
            elapsed = time.monotonic() - started

            snap = samples.snapshot()
            report["metrics"] = {
                **snap,
                "elapsed_s": round(elapsed, 3),
                "throughput_ops_s": round(snap["ops"] / elapsed, 2) if elapsed > 0 else 0.0,
            }
            report["metrics"]["cleaned_up"] = cleanup(ctx, "127.0.0.1", api_port)

            alive = proc.poll() is None
            report["checks"]["server_alive"] = alive
            report["checks"]["did_work"] = snap["ops"] > 0
            report["checks"]["error_rate_within_budget"] = snap["error_rate"] <= args.max_error_rate
            if args.max_p99_ms > 0:
                worst = max((v["p99"] for v in snap["per_verb"].values()), default=0.0)
                report["checks"]["p99_within_budget"] = worst <= args.max_p99_ms
                report["metrics"]["worst_p99_ms"] = worst
            report["ok"] = all(report["checks"].values())
        finally:
            shutdown = terminate_pgroup(proc)
            report["shutdown"] = shutdown
        report["server_log_tail"] = log_path.read_text(errors="replace")[-4000:]
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--bin-dir", default=os.environ.get("RK_LOAD_TEST_BIN_DIR"))
    parser.add_argument("--duration", type=float, default=30.0)
    parser.add_argument("--concurrency", type=int, default=8)
    parser.add_argument("--list-every", type=int, default=5)
    parser.add_argument("--max-error-rate", type=float, default=0.001)
    parser.add_argument("--max-p99-ms", type=float, default=0.0, help="0 disables the latency budget")
    parser.add_argument("--report-out", type=pathlib.Path)
    args = parser.parse_args(argv)
    check(args.duration > 0, "--duration must be > 0")
    check(args.concurrency > 0, "--concurrency must be > 0")
    check(0.0 <= args.max_error_rate <= 1.0, "--max-error-rate must be in [0, 1]")

    report = run_live(args)
    text = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if args.report_out:
        args.report_out.parent.mkdir(parents=True, exist_ok=True)
        tmp = args.report_out.with_suffix(args.report_out.suffix + ".tmp")
        tmp.write_text(text)
        tmp.replace(args.report_out)
    print(text, end="")
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
