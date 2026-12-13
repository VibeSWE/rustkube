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
import hashlib
import http.client
import importlib.util
import json
import math
import os
import pathlib
import re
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


def resolve_server_binary(bin_dir: str | None) -> pathlib.Path:
    target = pathlib.Path(os.environ.get("CARGO_TARGET_DIR", REPO_ROOT / "target"))
    base = pathlib.Path(bin_dir or os.environ.get("RK_SERVER_HA_BIN_DIR") or target / "release")
    for name in ("rustkube", "rustkube-server-single"):
        candidate = base / name
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return candidate
    raise GateError(f"no rustkube binary in {base}. Use tools/load-test/run.sh or pass --bin-dir")


def identify_build(binary: pathlib.Path) -> dict[str, Any]:
    """Identify the exact executable before timing. Prebuilt controls need no metadata."""
    digest = hashlib.sha256()
    with binary.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    result = {"sha256": digest.hexdigest()}
    manifest = binary.with_name(binary.name + ".build.json")
    if manifest.is_file():
        try:
            meta = json.loads(manifest.read_text())
        except (ValueError, UnicodeError) as exc:
            raise GateError(f"invalid build metadata in {manifest}") from exc
        check(isinstance(meta, dict) and meta.get("sha256") == result["sha256"],
              f"{manifest} does not match {binary}. Copy both files from the same build.")
        for key in ("tool", "policy", "revision", "rustc"):
            if isinstance(meta.get(key), str):
                result[key] = meta[key]
    return result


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
            if status is None or not 200 <= status < 300:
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
        for verb, summary in per_verb.items():
            summary["errors"] = errors[verb]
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
        started = time.perf_counter()
        for attempt in (0, 1):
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
            except (http.client.HTTPException, OSError):
                self.close()
                # A lost response can follow a committed write. Retrying it
                # would turn a transport failure into a spurious conflict.
                if attempt or method != "GET":
                    raise
        raise RuntimeError("unreachable retry state")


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
        started = time.perf_counter()
        try:
            status, raw, secs = client.request(method, path, body)
            samples.record(verb, secs, status)
            return status, raw
        except (http.client.HTTPException, OSError):
            samples.record(verb, time.perf_counter() - started, None)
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


def run_workers(args: argparse.Namespace, port: int, ctx: ssl.SSLContext) -> tuple[dict[str, Any], list[str]]:
    samples = Samples()
    stop = threading.Event()
    failures: list[str] = []
    lock = threading.Lock()

    def run(i: int) -> None:
        try:
            worker(i, "127.0.0.1", port, ctx, stop, samples, args.list_every)
            if not stop.is_set():
                raise RuntimeError("worker exited before the end of the run")
        except Exception as exc:  # propagate worker failures into the report
            with lock:
                failures.append(f"load-{i} {type(exc).__name__}: {exc}")
            stop.set()

    threads = [threading.Thread(target=run, args=(i,), name=f"load-{i}", daemon=True)
               for i in range(args.concurrency)]
    started = time.monotonic()
    try:
        for thread in threads:
            thread.start()
        stop.wait(args.duration)
    finally:
        stop.set()
        deadline = time.monotonic() + 15
        for thread in threads:
            if thread.ident is not None:
                thread.join(timeout=max(0.0, deadline - time.monotonic()))
    elapsed = time.monotonic() - started
    with lock:
        errors = [*failures, *(f"{t.name} did not stop" for t in threads if t.is_alive())]
    snap = samples.snapshot()
    snap["elapsed_s"] = round(elapsed, 3)
    snap["throughput_ops_s"] = round(snap["ops"] / elapsed, 2) if elapsed > 0 else 0.0
    return snap, errors


def metrics_evidence(raw: bytes) -> dict[str, Any]:
    """Require real observations of this workload. HELP and TYPE lines do not count."""
    expected = {"GET", "LIST", "POST", "PUT", "DELETE"}
    counts = {v: 0 for v in sorted(expected)}
    process = {}
    version = None
    for line in raw.decode().splitlines():
        if not line or line.startswith("#"):
            continue
        sample, _, text = line.rpartition(" ")
        try:
            value = float(text)
        except ValueError:
            continue
        if not math.isfinite(value) or value < 0:
            continue
        if sample in ("process_resident_memory_bytes", "process_cpu_seconds_total"):
            process[sample] = value
        elif sample.startswith("kubernetes_build_info{") and value == 1:
            version = dict(re.findall(r'(\w+)="([^"]*)"', sample)).get("git_version")
        elif sample.startswith("apiserver_request_sli_duration_seconds_count{") and value.is_integer():
            labels = dict(re.findall(r'(\w+)="([^"]*)"', sample))
            verb = labels.get("verb")
            if (verb in expected and labels.get("resource") == "configmaps" and not labels.get("subresource")
                    and labels.get("version") == "v1" and not labels.get("group") and "dry_run" not in labels):
                counts[verb] += int(value)
    ok = bool(version) and all(counts.values())
    if sys.platform.startswith("linux"):
        ok = ok and process.get("process_resident_memory_bytes", 0) > 0 and "process_cpu_seconds_total" in process
    return {"ok": ok, "configmap_sli_counts": counts, "version": version, **process}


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
        "build": identify_build(binary),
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

            snap, failures = run_workers(args, api_port, ctx)
            report["metrics"] = snap
            report["worker_failures"] = failures
            report["checks"]["workers_finished"] = not failures
            report["checks"]["all_verbs_succeeded"] = all(
                v["count"] > v["errors"] for v in snap["per_verb"].values())
            if not failures:
                try:
                    status, _, raw = https_request(api_port, "GET", "/metrics", ctx, timeout=10.0)
                    report["scrape"] = metrics_evidence(raw) if status == 200 else {"ok": False, "status": status}
                except (OSError, http.client.HTTPException, UnicodeError) as exc:
                    report["scrape"] = {"ok": False, "error": str(exc)}
                report["metrics"]["cleaned_up"] = cleanup(ctx, "127.0.0.1", api_port)
            if args.require_metrics:
                report["checks"]["metrics_observed"] = report.get("scrape", {}).get("ok", False)

            alive = proc.poll() is None
            report["checks"]["server_alive"] = alive
            report["checks"]["did_work"] = snap["ops"] > 0
            report["checks"]["error_rate_within_budget"] = snap["errors"] <= args.max_error_rate * snap["ops"]
            if args.max_p99_ms > 0:
                worst = max((v["p99"] for v in snap["per_verb"].values()), default=0.0)
                report["checks"]["p99_within_budget"] = worst <= args.max_p99_ms
                report["metrics"]["worst_p99_ms"] = worst
        finally:
            shutdown = terminate_pgroup(proc)
            report["shutdown"] = shutdown
            report["checks"]["clean_shutdown"] = (
                shutdown["exit_code"] == 0 and not shutdown["already_exited"]
                and not shutdown["sigterm_timed_out"] and not shutdown["sigkill_escalation"]
                and not shutdown["reap_timed_out"])
        report["ok"] = all(report["checks"].values())
        report["server_log_tail"] = log_path.read_text(errors="replace")[-4000:]
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Load test for the RustKube apiserver.")
    parser.add_argument("--bin-dir", default=os.environ.get("RK_LOAD_TEST_BIN_DIR"))
    parser.add_argument("--duration", type=float, default=30.0)
    parser.add_argument("--concurrency", type=int, default=8)
    parser.add_argument("--list-every", type=int, default=5)
    parser.add_argument("--max-error-rate", type=float, default=0.001)
    parser.add_argument("--max-p99-ms", type=float, default=0.0, help="0 disables the latency budget")
    parser.add_argument("--require-metrics", action="store_true", help="require positive SLI counts for all workload verbs, build info and Linux process metrics")
    parser.add_argument("--report-out", type=pathlib.Path)
    args = parser.parse_args(argv)
    if not math.isfinite(args.duration) or args.duration <= 0:
        parser.error("--duration must be finite and positive")
    if args.concurrency <= 0 or args.list_every <= 0:
        parser.error("--concurrency and --list-every must be positive")
    if not 0.0 <= args.max_error_rate <= 1.0:
        parser.error("--max-error-rate must be in [0, 1]")
    if not math.isfinite(args.max_p99_ms) or args.max_p99_ms < 0:
        parser.error("--max-p99-ms must be finite and nonnegative")

    try:
        report = run_live(args)
    except (GateError, OSError, subprocess.SubprocessError) as exc:
        report = {"gate": "load-test", "ok": False, "error": str(exc)}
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
