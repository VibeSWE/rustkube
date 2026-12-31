#!/usr/bin/env python3
"""Measurement side of the clusterloader2 harness (stdlib only; `python3 -I` safe).

clusterloader2 computes its Prometheus-based SLO measurements (APIResponsivenessPrometheus,
APIResponsivenessPrometheus_simple, SLOMeasurement, GenericPrometheusQuery) only with the Prometheus
stack it deploys INTO the cluster, which cannot run on simulated nodes (RustKube fake-runtime agents
or kubemark hollow nodes run no real containers). With --enable-prometheus-server=false those
measurements log "Prometheus is disabled, skipping". So this file runs ONE external Prometheus per
cluster on the runner, scraping the same control-plane /metrics endpoints on both sides, and
evaluates clusterloader2's own queries (copied verbatim from perf-tests
clusterloader2/pkg/measurement/common/slos/api_responsiveness_prometheus.go at PERF_TESTS_SHA, and its
1m recording rules from pkg/prometheus/manifests/prometheus-rules.yaml; `check-rules` fails when the
pinned rules file no longer contains them):

    cl2report.py certs       --kubectl K --kubeconfig KC --out DIR      # PEM files for scraping
    cl2report.py prom-config --scrape scrape.json --out DIR [--interval 5s]
    cl2report.py check-rules --upstream-rules prometheus-rules.yaml
    cl2report.py sample      --out samples.jsonl [--interval 10]
    cl2report.py dump-metrics --scrape scrape.json --out DIR            # raw /metrics of every job
    cl2report.py evaluate    --prom URL --start S --end E --target T --config C --cl2-report DIR
                             --cl2-exit CODE [--execution-log LOG] [--samples F] [--cluster F] --out result.json
    cl2report.py compare     --rk result.json [--up result.json] --out DIR

Every metric clusterloader2 reads from the control plane is listed in EXPECTED_METRICS with the
measurement that needs it; `evaluate` reports which are missing on the target or lack a label the
query groups by. Exit 0 ok, 2 usage, 3 check-rules drift, 4 Prometheus unreachable, 5 incomplete or failed run.
"""
from __future__ import annotations

import argparse
import base64
import datetime as dt
import glob
import json
import math
import os
import re
import signal
import ssl
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

# --- clusterloader2 queries (verbatim, perf-tests release-1.37) -----------------------------------
CL2_FILTERS = 'verb!="WATCH", subresource!~"log|exec|portforward|attach|proxy"'
CL2_LATENCY_QUERY = "quantile_over_time(0.99, %s{%s}[%s])"
CL2_SIMPLE_LATENCY_QUERY = "histogram_quantile(%.2f, sum(rate(%s_bucket{%s}[%s])) by (resource,  subresource, verb, scope, le))"
CL2_COUNT_QUERY = "sum(increase(%s_count{%s}[%s])) by (resource, subresource, scope, verb)"
CL2_COUNT_FAST_QUERY = "sum(increase(%s_bucket{%s}[%s])) by (resource, subresource, scope, verb)"
CL2_FAST_FILTERS = (
    'verb!~"WATCH|LIST", subresource!="proxy", le="1"',
    'scope!="cluster", verb="LIST", le="5"',
    'scope="cluster", verb="LIST", le="30"',
)
LATENCY_WINDOW_S = 300  # clusterloader2 latencyWindowSize: the first 5 minutes are skipped

SLI_METRIC = "apiserver_request_sli_duration_seconds"      # what clusterloader2 uses for v1.26+
DURATION_METRIC = "apiserver_request_duration_seconds"     # also reported, so both sides compare
RULE_NAMES = {SLI_METRIC: "apiserver:apiserver_request_sli_latency_1m:histogram_quantile",
              DURATION_METRIC: "apiserver:apiserver_request_latency_1m:histogram_quantile"}
QUANTILES = (0.5, 0.9, 0.99)

# metric -> (component, label keys the clusterloader2 query groups or filters by, consumer)
EXPECTED_METRICS: dict[str, tuple[str, tuple[str, ...], str]] = {
    "apiserver_request_sli_duration_seconds_bucket": (
        "apiserver", ("resource", "subresource", "verb", "scope", "le"),
        "APIResponsivenessPrometheus(+_simple) latency/count/slow-count queries, SLOMeasurement, "
        "recording rule apiserver:apiserver_request_sli_latency_1m:histogram_quantile"),
    "apiserver_request_duration_seconds_bucket": (
        "apiserver", ("resource", "subresource", "verb", "scope", "le"),
        "recording rule apiserver:apiserver_request_latency_1m (pre-1.23 path), MetricsForE2E"),
    "apiserver_watch_list_duration_seconds_bucket": (
        "apiserver", ("group", "version", "resource", "scope", "le"),
        "APIResponsivenessPrometheus WATCHLIST rows (empty is valid when no WATCHLIST ran)"),
    "kubernetes_build_info": (
        "apiserver", ("major", "minor", "git_version"),
        "recording rule apiserver:request_latency:rate5m (`and on (job) kubernetes_build_info{minor=...}`)"),
    "apiserver_request_total": ("apiserver", ("verb", "resource", "code"), "MetricsForE2E, error rates"),
    "apiserver_resource_size_estimate_bytes": ("apiserver", ("resource",), "load: ResourceSize (GenericPrometheusQuery)"),
    "apiserver_resource_objects": ("apiserver", ("resource",), "load: ResourceSize (GenericPrometheusQuery)"),
    "apiserver_watch_cache_initializations_total": ("apiserver", ("resource",), "load: WatchCacheInitializations"),
    "apiserver_terminated_watchers_total": ("apiserver", ("resource",), "load: TerminatedWatchers"),
    "apiserver_init_events_total": ("apiserver", ("resource",), "load: InitEvents"),
    "process_cpu_seconds_total": ("control-plane", (), "kubelet-measurements / control-plane CPU usage"),
    "process_resident_memory_bytes": ("control-plane", (), "kubelet-measurements / control-plane memory"),
    "scheduler_pod_scheduling_sli_duration_seconds_bucket": ("scheduler", ("le",), "TestMetrics: SchedulingMetrics"),
    "scheduler_scheduling_algorithm_duration_seconds_bucket": ("scheduler", ("le",), "TestMetrics: SchedulingMetrics"),
    "scheduler_framework_extension_point_duration_seconds_bucket": (
        "scheduler", ("extension_point", "le"), "TestMetrics: SchedulingMetrics"),
    "etcd_request_duration_seconds_bucket": ("storage", ("operation", "le"), "MetricsForE2E (storage latency)"),
}

# Diagnostics (not clusterloader2 SLIs): where time goes. "%(D)s" = the run window.
DIAG_QUERIES: dict[str, str] = {
    "requests_by_code": "sum(increase(apiserver_request_total[%(D)s])) by (code)",
    "requests_by_verb": "sum(increase(apiserver_request_total[%(D)s])) by (verb)",
    "storage_p99_s": "histogram_quantile(0.99, sum(rate(etcd_request_duration_seconds_bucket[%(D)s])) by (operation, le))",
    "storage_p50_s": "histogram_quantile(0.5, sum(rate(etcd_request_duration_seconds_bucket[%(D)s])) by (operation, le))",
    "sched_attempt_p99_s": "histogram_quantile(0.99, sum(rate(scheduler_scheduling_attempt_duration_seconds_bucket[%(D)s])) by (result, le))",
    "sched_attempts": "sum(increase(scheduler_schedule_attempts_total[%(D)s])) by (result)",
    "sched_e2e_p99_s": "histogram_quantile(0.99, sum(rate(scheduler_pod_scheduling_sli_duration_seconds_bucket[%(D)s])) by (le))",
    "inflight_max": "max(max_over_time(apiserver_current_inflight_requests[%(D)s])) by (request_kind)",
    "apf_rejected": "sum(increase(apiserver_flowcontrol_rejected_requests_total[%(D)s])) by (reason)",
    "watchers_max": "sum(max_over_time(apiserver_registered_watchers[%(D)s]))",
    "watch_events": "sum(increase(apiserver_watch_events_total[%(D)s]))",
    "workqueue_depth_max": "topk(8, max(max_over_time(workqueue_depth[%(D)s])) by (name))",
    "workqueue_wait_p99_s": "topk(8, histogram_quantile(0.99, sum(rate(workqueue_queue_duration_seconds_bucket[%(D)s])) by (name, le)))",
}


class UsageError(Exception):
    pass


# --- scrape setup --------------------------------------------------------------------------------
def kubeconfig_certs(flat: dict[str, Any], out: Path) -> dict[str, str]:
    """Writes ca.crt / client.crt / client.key from a `kubectl config view --raw --flatten -o json`
    of the current context; returns {server, ca_file, cert_file, key_file}."""
    ctx_name = flat.get("current-context")
    ctx = next((c["context"] for c in flat.get("contexts") or [] if c.get("name") == ctx_name), None)
    if ctx is None:
        raise UsageError("kubeconfig has no current context")
    cluster = next(c["cluster"] for c in flat["clusters"] if c.get("name") == ctx["cluster"])
    user = next(u["user"] for u in flat["users"] if u.get("name") == ctx["user"])
    out.mkdir(parents=True, exist_ok=True)
    files = {}
    for key, src, name in (("ca_file", cluster.get("certificate-authority-data"), "ca.crt"),
                           ("cert_file", user.get("client-certificate-data"), "client.crt"),
                           ("key_file", user.get("client-key-data"), "client.key")):
        if not src:
            raise UsageError(f"kubeconfig current context lacks {name} data (client-certificate auth needed)")
        p = out / name
        fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(base64.b64decode(src))
        files[key] = str(p)
    return {"server": cluster["server"], **files}


def prom_config(scrape: dict[str, Any], interval: str, rules_file: str) -> str:
    """prometheus.yml (JSON is valid YAML) from a scrape.json {target, jobs:[...]}."""
    jobs = []
    for j in scrape["jobs"]:
        tls: dict[str, Any] = {}
        for k in ("ca_file", "cert_file", "key_file", "server_name", "insecure_skip_verify"):
            if k in j:
                tls[k] = j[k]
        job = {"job_name": j["job"], "scheme": j.get("scheme", "https"), "metrics_path": j.get("path", "/metrics"),
               "scrape_interval": interval, "scrape_timeout": interval,
               "static_configs": [{"targets": j["targets"], "labels": {"cluster": scrape["target"]}}]}
        if tls:
            job["tls_config"] = tls
        jobs.append(job)
    cfg = {"global": {"scrape_interval": interval, "evaluation_interval": interval},
           "rule_files": [rules_file], "scrape_configs": jobs}
    return json.dumps(cfg, indent=1)


def recording_rules() -> list[dict[str, Any]]:
    """clusterloader2's apiserver 1m recording rules, for the SLI metric and the duration metric."""
    rules = []
    for metric, record in RULE_NAMES.items():
        for q, label in ((0.99, "0.99"), (0.9, "0.90"), (0.5, "0.50")):
            expr = f"histogram_quantile({q:g}, sum(rate({metric}_bucket[1m])) by (resource,  subresource, verb, scope, le))"
            rules.append({"record": record, "expr": expr, "labels": {"quantile": label}})
    return rules


def rules_file() -> str:
    return json.dumps({"groups": [{"name": "apiserver.1m.rules", "rules": recording_rules()}]}, indent=1)


def rules_drift(upstream_text: str) -> list[str]:
    """Rule expressions of recording_rules() that the pinned upstream rules file lacks."""
    norm = re.sub(r"\s+", " ", upstream_text)
    missing = []
    for r in recording_rules():
        if re.sub(r"\s+", " ", r["expr"]) not in norm or r["record"] not in norm:
            missing.append(f'{r["record"]}{{quantile="{r["labels"]["quantile"]}"}}: {r["expr"]}')
    return missing


# --- process sampler -----------------------------------------------------------------------------
def role_of(argv: list[str]) -> str | None:
    if not argv:
        return None
    exe = os.path.basename(argv[0])
    rest = argv[1:3]
    if exe in ("rustkube", "rustkube-server-single") and "server" in rest:
        return "rk-server"
    if exe == "rustkube" and "agent" in rest:
        return "rk-agent"
    if exe == "kubemark":
        return "hollow-node"
    if exe in ("kube-apiserver", "etcd", "kube-scheduler", "kube-controller-manager", "prometheus", "clusterloader"):
        return exe
    if exe == "kubelet":
        return "kind-kubelet"
    return None


def read_proc(pid: str, clk: int) -> tuple[list[str], int, float] | None:
    try:
        argv = Path(f"/proc/{pid}/cmdline").read_bytes().split(b"\0")
        stat = Path(f"/proc/{pid}/stat").read_text()
        status = Path(f"/proc/{pid}/status").read_text()
    except OSError:
        return None
    fields = stat.rsplit(")", 1)[1].split()
    m = re.search(r"^VmRSS:\s+(\d+)\s+kB", status, re.M)
    return ([a.decode(errors="replace") for a in argv if a], int(m.group(1)) * 1024 if m else 0,
            (int(fields[11]) + int(fields[12])) / clk)


def sample_once(clk: int) -> dict[str, dict[str, float]]:
    roles: dict[str, dict[str, float]] = {}
    for pid in os.listdir("/proc"):
        if not pid.isdigit():
            continue
        r = read_proc(pid, clk)
        if r is None:
            continue
        role = role_of(r[0])
        if role is None:
            continue
        acc = roles.setdefault(role, {"n": 0, "rss": 0, "rss_max1": 0, "cpu": 0.0})
        acc["n"] += 1
        acc["rss"] += r[1]
        acc["rss_max1"] = max(acc["rss_max1"], r[1])
        acc["cpu"] += r[2]
    return roles


def summarize_samples(rows: list[dict[str, Any]]) -> dict[str, dict[str, float]]:
    """Per role: peak process count, peak total RSS (MiB), peak single-process RSS (MiB) and mean
    CPU cores (cumulative CPU delta of the processes alive at both ends / wall time)."""
    out: dict[str, dict[str, float]] = {}
    if not rows:
        return out
    roles = sorted({r for row in rows for r in row["roles"]})
    for role in roles:
        seen = [row for row in rows if role in row["roles"]]
        first, last = seen[0], seen[-1]
        wall = last["t"] - first["t"]
        cpu = last["roles"][role]["cpu"] - first["roles"][role]["cpu"]
        out[role] = {
            "procs_max": max(r["roles"][role]["n"] for r in seen),
            "rss_mib_peak_total": round(max(r["roles"][role]["rss"] for r in seen) / 2**20, 1),
            "rss_mib_peak_one": round(max(r["roles"][role]["rss_max1"] for r in seen) / 2**20, 1),
            "cpu_cores_mean": round(cpu / wall, 3) if wall > 0 and cpu >= 0 else None,
        }
    return out


def cmd_sample(a: argparse.Namespace) -> int:
    clk = os.sysconf("SC_CLK_TCK")
    stop = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    with open(a.out, "w", encoding="utf-8") as f:
        while not stop.is_set():
            f.write(json.dumps({"t": round(time.time(), 1), "roles": sample_once(clk)}) + "\n")
            f.flush()
            stop.wait(a.interval)
    return 0


def fetch_metrics(job: dict[str, Any], timeout: float = 60) -> bytes:
    """One scrape of a scrape.json job, outside Prometheus (raw evidence of names and labels)."""
    ctx = ssl.create_default_context(cafile=job.get("ca_file"))
    if job.get("insecure_skip_verify") or not job.get("ca_file"):
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    if job.get("cert_file"):
        ctx.load_cert_chain(job["cert_file"], job["key_file"])
    url = f"{job.get('scheme', 'https')}://{job['targets'][0]}{job.get('path', '/metrics')}"
    with urllib.request.urlopen(url, timeout=timeout, context=ctx if url.startswith("https") else None) as r:
        return r.read()


# --- Prometheus evaluation -----------------------------------------------------------------------
def prom_duration(seconds: float) -> str:
    return f"{max(1, int(math.ceil(seconds)))}s"


def prom_query(url: str, q: str, at: float) -> list[dict[str, Any]]:
    data = urllib.parse.urlencode({"query": q, "time": f"{at:.3f}"}).encode()
    req = urllib.request.Request(url.rstrip("/") + "/api/v1/query", data=data)
    with urllib.request.urlopen(req, timeout=120) as r:
        body = json.load(r)
    if body.get("status") != "success":
        raise RuntimeError(f"query failed: {q}: {body}")
    return body["data"]["result"]


def prom_get(url: str, path: str, params: dict[str, str]) -> Any:
    full = url.rstrip("/") + path + "?" + urllib.parse.urlencode(params)
    with urllib.request.urlopen(full, timeout=120) as r:
        return json.load(r)["data"]


def call_key(m: dict[str, str]) -> str:
    return "|".join(m.get(k, "") for k in ("verb", "scope", "resource", "subresource"))


def slo_threshold_s(verb: str, scope: str) -> float:
    """clusterloader2 / sig-scalability API call latency SLO thresholds."""
    if verb == "LIST":
        return 30.0 if scope == "cluster" else 5.0
    return 1.0


def as_float(v: str) -> float | None:
    try:
        f = float(v)
    except (TypeError, ValueError):
        return None
    return None if math.isnan(f) or math.isinf(f) else f


def api_calls(q: Any, metric: str, start: float, end: float) -> dict[str, Any]:
    """clusterloader2's API responsiveness for one histogram metric: per call key the simple
    p50/p90/p99 over the run, the SLI-style p99 (quantile_over_time of the 1m p99, first 5 min
    skipped), counts and slow counts; plus the SLO violations of the p99s."""
    dur = end - start
    D = prom_duration(dur)
    calls: dict[str, dict[str, Any]] = {}

    def row(m: dict[str, str]) -> dict[str, Any]:
        return calls.setdefault(call_key(m), {k: m.get(k, "") for k in ("verb", "scope", "resource", "subresource")})

    for qq in QUANTILES:
        for s in q(CL2_SIMPLE_LATENCY_QUERY % (qq, metric, CL2_FILTERS, D), end):
            v = as_float(s["value"][1])
            if v is not None:
                row(s["metric"])[f"p{int(qq * 100)}_s"] = v
    # A whole-run p99 is diagnostic. It cannot stand in for the recorded
    # one-minute quantiles after the five-minute warm-up.
    if dur > LATENCY_WINDOW_S:
        lat_d = prom_duration(dur - LATENCY_WINDOW_S)
        for s in q(CL2_LATENCY_QUERY % (RULE_NAMES[metric], CL2_FILTERS + ', quantile="0.99"', lat_d), end):
            v = as_float(s["value"][1])
            if v is not None and v >= 0:
                row(s["metric"])["sli_p99_s"] = v
    for s in q(CL2_COUNT_QUERY % (metric, CL2_FILTERS, D), end):
        count = as_float(s["value"][1])
        if count is not None and count >= 0:
            row(s["metric"])["count"] = round(count)
    fast: dict[str, int] = {}
    for f in CL2_FAST_FILTERS:
        for s in q(CL2_COUNT_FAST_QUERY % (metric, f, D), end):
            count = as_float(s["value"][1])
            if count is not None and count >= 0:
                fast[call_key(s["metric"])] = round(count)
    violations = []
    measured = 0
    for k, r in calls.items():
        if "count" in r and k in fast:
            r["slow_count"] = max(0, r["count"] - fast[k])
        thr = slo_threshold_s(r["verb"], r["scope"])
        p99 = r.get("sli_p99_s")
        if p99 is None or not r.get("count"):
            continue
        measured += 1
        if p99 > thr:
            violations.append({"call": k, "p99_s": p99, "threshold_s": thr})
    top = sorted(((r["p99_s"], k) for k, r in calls.items() if "p99_s" in r), reverse=True)[:10]
    return {"metric": metric, "present": bool(calls), "calls": calls, "measured_calls": measured,
            "slo_violations": violations if measured else None,
            "top_p99": [{"call": k, "p99_s": v, "count": calls[k].get("count")} for v, k in top]}


def empty_labels(metrics_dir: Path | None) -> dict[str, set[str]]:
    """Recover explicitly empty labels such as group="" on core WatchLists.

    Prometheus removes them on ingest. Raw text can explain a missing label
    on a known series, but cannot supply a missing metric or a measurement.
    """
    labels: dict[str, set[str]] = {}
    if metrics_dir is None:
        return labels
    pair = re.compile(r'([a-zA-Z_]\w*)="((?:[^"\\]|\\.)*)"')
    for path in metrics_dir.glob("metrics-*.txt"):
        with path.open(encoding="utf-8") as f:
            for line in f:
                metric, _, fields = line.partition("{")
                if metric not in EXPECTED_METRICS:
                    continue
                for key, value in pair.findall(fields.rpartition("}")[0]):
                    if not value:
                        labels.setdefault(metric, set()).add(key)
    return labels


def metric_gaps(names: set[str], labels_of: Any) -> list[dict[str, Any]]:
    gaps = []
    for metric, (component, keys, consumer) in EXPECTED_METRICS.items():
        if metric not in names:
            gaps.append({"metric": metric, "component": component, "problem": "missing", "consumer": consumer})
            continue
        have = labels_of(metric)
        lacking = [k for k in keys if k not in have]
        if lacking:
            gaps.append({"metric": metric, "component": component, "problem": f"lacks labels {lacking}",
                         "consumer": consumer})
    return gaps


def parse_cl2_report(report_dir: Path) -> dict[str, Any]:
    """clusterloader2's own summaries (PodStartupLatency, SchedulingThroughput, ...) and junit."""
    out: dict[str, Any] = {"measurements": {}, "steps": [], "failures": []}
    for p in sorted(glob.glob(str(report_dir / "*.json"))):
        name = os.path.basename(p)
        try:
            data = json.loads(Path(p).read_text())
        except (OSError, ValueError):
            continue
        key = re.sub(r"_\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}.*$", "", name[:-5])
        if isinstance(data, dict) and isinstance(data.get("dataItems"), list):
            items = {}
            for it in data["dataItems"]:
                lab = it.get("labels") or {}
                label = lab.get("Metric") or ",".join(f"{k}={v}" for k, v in sorted(lab.items())) or "value"
                vals = {k: v for k, v in (it.get("data") or {}).items() if isinstance(v, (int, float))}
                items[label] = {"unit": it.get("unit", ""), **vals}
            out["measurements"][key] = items
        elif isinstance(data, dict) and any(k in data for k in ("perc50", "perc90", "perc99")):
            out["measurements"][key] = {"throughput": {"unit": "pods/s", **{k: v for k, v in data.items()
                                                                           if isinstance(v, (int, float))}}}
    junit = report_dir / "junit.xml"
    if junit.exists():
        try:
            root = ET.parse(junit).getroot()
        except ET.ParseError:
            out["error"] = "invalid junit.xml"
            root = None
        for tc in (root.iter("testcase") if root is not None else []):
            fail = tc.find("failure")
            if fail is None:
                fail = tc.find("error")
            if tc.find("skipped") is not None:
                continue
            step = {"name": tc.get("name", ""), "time_s": as_float(tc.get("time", "")) or 0.0,
                    "failed": fail is not None}
            out["steps"].append(step)
            if fail is not None:
                out["failures"].append({"step": step["name"], "message": (fail.get("message") or fail.text or "")[:1500]})
    return out


def execution_info(log: Path, start: float, end: float) -> tuple[tuple[float, float] | None, int]:
    """Read the step window and the kubelet failures CL2 omits from JUnit.

    The pinned executor's UTC log omits the year. Resolve New Year's rollover
    from the command's wall-clock bounds.
    """
    pattern = re.compile(r'^I(\d{4} \d\d:\d\d:\d\d\.\d+) +\d+ simple_test_executor\.go:\d+\] '
                         r'Step ".*" (started|ended)$')
    years = sorted({dt.datetime.fromtimestamp(t, dt.timezone.utc).year for t in (start, end)})
    first = last = None
    kubelet_errors = 0
    with log.open(errors="replace") as lines:
        for line in lines:
            if "resource_gather_worker.go:" in line and "error while reading data from" in line:
                kubelet_errors += 1
            match = pattern.match(line)
            if not match:
                continue
            for year in years:
                try:
                    stamp = dt.datetime.strptime(str(year) + match[1], "%Y%m%d %H:%M:%S.%f")
                except ValueError:
                    continue
                at = stamp.replace(tzinfo=dt.timezone.utc).timestamp()
                if start <= at <= end:
                    if match[2] == "started" and first is None:
                        first = at
                    if match[2] == "ended":
                        last = at
                    break
    window = (first, last) if first is not None and last is not None and first < last else None
    return window, kubelet_errors


def cmd_evaluate(a: argparse.Namespace) -> int:
    def q(query: str, at: float) -> list[dict[str, Any]]:
        try:
            return prom_query(a.prom, query, at)
        except (OSError, RuntimeError, ValueError, KeyError) as e:
            result.setdefault("query_errors", []).append(f"{query}: {e}")
            return []

    start, end = a.start, a.end
    result: dict[str, Any] = {"target": a.target, "config": a.config, "command_duration_s": round(end - start, 1)}
    if a.execution_log:
        window, result["kubelet_read_failures"] = execution_info(a.execution_log, start, end)
        if window is None:
            result["window_error"] = "ClusterLoader2 workload timestamps unavailable"
        else:
            start, end = window
    result.update(start=start, end=end, duration_s=round(end - start, 1))
    try:
        names = set(prom_get(a.prom, "/api/v1/label/__name__/values", {}))
    except (OSError, ValueError, KeyError) as e:
        print(f"Prometheus unreachable: {e}", file=sys.stderr)
        return 4
    result["metric_names"] = len(names)
    empty = empty_labels(a.metrics_dir)

    def labels_of(metric: str) -> set[str]:
        try:
            series = prom_get(a.prom, "/api/v1/series", {"match[]": metric, "start": str(start), "end": str(end)})
        except (OSError, ValueError, KeyError) as e:
            result.setdefault("query_errors", []).append(f"{metric} series: {e}")
            return set()
        # Every series: Prometheus drops empty labels, so a label such as
        # `subresource` shows up only on the few series that carry a value.
        keys = {k for s in series for k in s} - {"__name__", "job", "instance", "cluster"}
        return keys | empty.get(metric, set())

    result["metric_gaps"] = metric_gaps(names, labels_of)
    result["api"] = {m: api_calls(q, m, start, end) for m in (SLI_METRIC, DURATION_METRIC)}
    D = prom_duration(end - start)
    diag = {}
    for name, query in DIAG_QUERIES.items():
        rows = []
        for s in q(query % {"D": D}, end):
            v = as_float(s["value"][1])
            if v is not None:
                rows.append({"labels": s["metric"], "value": v})
        diag[name] = rows
    result["diagnostics"] = diag
    result["cl2"] = parse_cl2_report(a.cl2_report) if a.cl2_report else {}
    result["cl2_exit"] = a.cl2_exit
    result["assessment"] = assess(result)
    if a.samples and a.samples.exists():
        rows = [json.loads(line) for line in a.samples.read_text().splitlines() if line.strip()]
        result["usage"] = summarize_samples([row for row in rows if start <= row["t"] <= end])
    if a.cluster and a.cluster.exists():
        result["cluster"] = json.loads(a.cluster.read_text())
    a.out.write_text(json.dumps(result, indent=1, sort_keys=True))
    if result["assessment"]["status"] != "passed":
        print("ClusterLoader2: " + ", ".join(result["assessment"]["reasons"]), file=sys.stderr)
        return 5
    return 0


# --- comparison ----------------------------------------------------------------------------------
def fmt(v: Any) -> str:
    if v is None:
        return "-"
    if isinstance(v, float):
        return f"{v:.3f}" if abs(v) < 100 else f"{v:.0f}"
    return str(v)


def comparison_rows(rk: dict[str, Any], up: dict[str, Any]) -> list[tuple[str, str, Any, Any]]:
    rows: list[tuple[str, str, Any, Any]] = []
    for metric in (SLI_METRIC, DURATION_METRIC):
        rc = ((rk.get("api") or {}).get(metric) or {}).get("calls") or {}
        uc = ((up.get("api") or {}).get(metric) or {}).get("calls") or {}
        short = "sli" if metric == SLI_METRIC else "duration"
        for k in sorted(set(rc) | set(uc), key=lambda k: -max((rc.get(k) or {}).get("count") or 0,
                                                              (uc.get(k) or {}).get("count") or 0))[:25]:
            r, u = rc.get(k) or {}, uc.get(k) or {}
            for stat in ("p50_s", "p90_s", "p99_s", "sli_p99_s", "count"):
                if stat in r or stat in u:
                    rows.append((f"api[{short}] {k}", stat, r.get(stat), u.get(stat)))
    rm = (rk.get("cl2") or {}).get("measurements") or {}
    um = (up.get("cl2") or {}).get("measurements") or {}
    for meas in sorted(set(rm) | set(um)):
        if meas.startswith("ResourceUsageSummary") and (rk.get("kubelet_read_failures") or up.get("kubelet_read_failures")):
            continue
        for label in sorted(set(rm.get(meas) or {}) | set(um.get(meas) or {})):
            r, u = (rm.get(meas) or {}).get(label) or {}, (um.get(meas) or {}).get(label) or {}
            for stat in ("Perc50", "Perc90", "Perc99", "perc50", "perc90", "perc99", "max"):
                if stat in r or stat in u:
                    rows.append((f"cl2 {meas} {label} [{r.get('unit') or u.get('unit') or ''}]", stat, r.get(stat), u.get(stat)))
    ru, uu = rk.get("usage") or {}, up.get("usage") or {}
    for role in sorted(set(ru) | set(uu)):
        for stat in ("cpu_cores_mean", "rss_mib_peak_total", "rss_mib_peak_one", "procs_max"):
            rows.append((f"usage {role}", stat, (ru.get(role) or {}).get(stat), (uu.get(role) or {}).get(stat)))
    rs = {s["name"]: s for s in (rk.get("cl2") or {}).get("steps") or []}
    us = {s["name"]: s for s in (up.get("cl2") or {}).get("steps") or []}
    for name in [n for n in rs if n in us] + [n for n in rs if n not in us] + [n for n in us if n not in rs]:
        rows.append((f"step {name}", "time_s", (rs.get(name) or {}).get("time_s"), (us.get(name) or {}).get("time_s")))
    return rows


def assess(result: dict[str, Any]) -> dict[str, Any]:
    """An absent result, failed workload and valid zero violations are distinct."""
    if not result:
        return {"status": "missing", "reasons": ["no usable result.json"]}
    cl2 = result.get("cl2") or {}
    sli = (result.get("api") or {}).get(SLI_METRIC) or {}
    errors = []
    gaps = []
    cluster = result.get("cluster") or {}
    ready = cluster.get("nodes_ready")
    wanted = cluster.get("nodes_wanted")
    if type(ready) is not int or ready <= 0:
        gaps.append("no positive ready node count")
    elif wanted is not None and (type(wanted) is not int or ready != wanted):
        errors.append(f"{ready} ready nodes, expected {wanted}")
    if result.get("cl2_exit") is None:
        gaps.append("unknown ClusterLoader2 exit code")
    elif result["cl2_exit"] != 0:
        errors.append(f"ClusterLoader2 exited {result['cl2_exit']}")
    if cl2.get("failures"):
        errors.append(f"{len(cl2['failures'])} failed steps")
    if not cl2.get("steps"):
        gaps.append(cl2.get("error", "no completed JUnit steps"))
    if result.get("query_errors"):
        gaps.append(f"{len(result['query_errors'])} Prometheus queries failed")
    if result.get("window_error"):
        gaps.append(result["window_error"])
    if (result.get("duration_s") or 0) <= LATENCY_WINDOW_S:
        gaps.append("run did not exceed the five-minute warm-up")
    elif not sli.get("present"):
        gaps.append("request SLI histogram unavailable")
    elif not sli.get("measured_calls") or sli.get("slo_violations") is None:
        gaps.append("no post-warm-up SLI p99 with requests")
    elif sli["slo_violations"]:
        errors.append(f"{len(sli['slo_violations'])} request latency SLO violations")
    return {"status": "failed" if errors else "incomplete" if gaps else "passed", "reasons": errors + gaps}


def comparison_problem(rk: dict[str, Any], up: dict[str, Any]) -> str:
    if not rk or not up:
        return ""
    if not rk.get("config") or rk.get("config") != up.get("config"):
        return "workload configurations differ or are missing"
    nodes = [(side.get("cluster") or {}).get("nodes_ready") for side in (rk, up)]
    if any(type(n) is not int or n <= 0 for n in nodes) or nodes[0] != nodes[1]:
        return "ready node counts differ or are missing"
    return ""


def render_summary(rk: dict[str, Any], up: dict[str, Any], note: str, *, upstream: bool = True,
                   config: str = "") -> str:
    config = config or rk.get("config") or up.get("config") or "unknown"
    lines = [f"### ClusterLoader2 `{config}`", ""]
    if note:
        lines += [note, ""]
    lines += ["Status covers the workload and request latency SLO. Resource coverage is reported separately.", ""]
    for side, r in (("RustKube", rk), ("Upstream", up)):
        if side == "Upstream" and not upstream:
            lines.append("- Upstream comparison was disabled.")
            continue
        verdict = assess(r)
        reasons = ", ".join(verdict["reasons"])
        lines.append(f"- **{side} {verdict['status']}**" + (f" — {reasons}" if reasons else ""))
        if not r:
            continue
        sli = (r.get("api") or {}).get(SLI_METRIC) or {}
        if not r.get("window_error") and sli.get("measured_calls") and sli.get("slo_violations") is not None:
            lines.append(f"  - {len(sli['slo_violations'])} latency violations across "
                         f"{sli['measured_calls']} measured API call types")
            for v in sli["slo_violations"][:10]:
                lines.append(f"  - `{v['call']}` p99 {fmt(v['p99_s'])} s exceeds {v['threshold_s']} s")
        else:
            lines.append("  - Request latency SLO was not measured.")
        lines.append(f"  - {(r.get('cluster') or {}).get('nodes_ready', '?')} nodes, {fmt(r.get('duration_s'))} s")
        if r.get("kubelet_read_failures"):
            lines.append(f"  - Kubelet resource data is incomplete ({r['kubelet_read_failures']} failed reads). "
                         "Host process samples are independent of kubelet data.")
        for failure in ((r.get("cl2") or {}).get("failures") or [])[:10]:
            lines.append(f"  - Failed step `{failure['step']}` — {failure['message'][:400]}")
        for error in (r.get("query_errors") or [])[:3]:
            lines.append(f"  - Query error `{error[:400]}`")
    gaps = rk.get("metric_gaps") or []
    if gaps:
        lines += ["", "#### RustKube metric gaps", ""]
        lines += [f"- `{g['metric']}` {g['problem']} -> {g['consumer']}" for g in gaps]
    problem = comparison_problem(rk, up)
    if problem:
        lines += ["", f"Comparison withheld because {problem}."]
        return "\n".join(lines) + "\n"
    rows = comparison_rows(rk, up)
    if rows:
        lines += ["", "| measurement | stat | RustKube | upstream | RK/up |" if upstream else
                  "| measurement | stat | RustKube |", "|---|---|---|---|---|" if upstream else "|---|---|---|"]
    for name, stat, r, u in rows:
        ratio = f"{r / u:.2f}" if isinstance(r, (int, float)) and isinstance(u, (int, float)) and u else "-"
        name = name.replace("|", r"\|").replace("\n", " ")
        lines.append(f"| {name} | {stat} | {fmt(r)} |" + (f" {fmt(u)} | {ratio} |" if upstream else ""))
    return "\n".join(lines) + "\n"


def cmd_compare(a: argparse.Namespace) -> int:
    def read(path: Path | None, target: str) -> dict[str, Any]:
        if not path:
            return {}
        try:
            result = json.loads(path.read_text())
            if (isinstance(result, dict) and result.get("target") == target
                    and (not a.config or result.get("config") == a.config)):
                return result
        except (OSError, ValueError):
            pass
        print(f"missing, invalid or mismatched {target} result at {path}", file=sys.stderr)
        return {}

    rk = read(a.rk, "rustkube")
    up = read(a.up, "upstream")
    checks = {"rustkube": assess(rk), "upstream": assess(up) if a.up else {"status": "disabled"}}
    a.out.mkdir(parents=True, exist_ok=True)
    problem = comparison_problem(rk, up)
    if problem:
        checks["comparison"] = {"status": "incomplete", "reasons": [problem]}
    rows = [] if problem else [{"measurement": n, "stat": s, "rustkube": r, "upstream": u} for n, s, r, u in comparison_rows(rk, up)]
    (a.out / "compare.json").write_text(json.dumps({"rows": rows, "assessment": checks, "rk_gaps": rk.get("metric_gaps"),
                                                    "up_gaps": up.get("metric_gaps")}, indent=1))
    (a.out / "summary.txt").write_text(render_summary(rk, up, a.note, upstream=a.up is not None, config=a.config))
    return 0 if all(v["status"] in ("passed", "disabled") for v in checks.values()) else 5


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("certs")
    p.add_argument("--kubectl", required=True)
    p.add_argument("--kubeconfig", required=True)
    p.add_argument("--out", type=Path, required=True)
    p = sub.add_parser("prom-config")
    p.add_argument("--scrape", type=Path, required=True)
    p.add_argument("--out", type=Path, required=True)
    p.add_argument("--interval", default="5s")
    p = sub.add_parser("check-rules")
    p.add_argument("--upstream-rules", type=Path, required=True)
    p = sub.add_parser("sample")
    p.add_argument("--out", type=Path, required=True)
    p.add_argument("--interval", type=float, default=10.0)
    p = sub.add_parser("dump-metrics")
    p.add_argument("--scrape", type=Path, required=True)
    p.add_argument("--out", type=Path, required=True)
    p = sub.add_parser("evaluate")
    p.add_argument("--prom", required=True)
    p.add_argument("--start", type=float, required=True)
    p.add_argument("--end", type=float, required=True)
    p.add_argument("--target", required=True)
    p.add_argument("--config", required=True)
    p.add_argument("--cl2-report", type=Path)
    p.add_argument("--execution-log", type=Path, help="UTC clusterloader log to exclude setup and teardown")
    p.add_argument("--metrics-dir", type=Path, help="final raw scrapes, to identify empty labels")
    p.add_argument("--cl2-exit", type=int, required=True)
    p.add_argument("--samples", type=Path)
    p.add_argument("--cluster", type=Path)
    p.add_argument("--out", type=Path, required=True)
    p = sub.add_parser("compare")
    p.add_argument("--rk", type=Path, required=True)
    p.add_argument("--config", choices=("density", "load"))
    p.add_argument("--up", type=Path)
    p.add_argument("--note", default="")
    p.add_argument("--out", type=Path, required=True)
    a = ap.parse_args(argv)
    try:
        if a.cmd == "certs":
            r = subprocess.run([a.kubectl, "--kubeconfig", a.kubeconfig, "config", "view", "--raw", "--flatten",
                                "--minify", "-o", "json"], capture_output=True, text=True, check=False)
            if r.returncode != 0:
                raise UsageError(f"kubectl config view failed: {r.stderr.strip()}")
            print(json.dumps(kubeconfig_certs(json.loads(r.stdout), a.out)))
            return 0
        if a.cmd == "prom-config":
            scrape = json.loads(a.scrape.read_text())
            a.out.mkdir(parents=True, exist_ok=True)
            (a.out / "rules.yml").write_text(rules_file())
            (a.out / "prometheus.yml").write_text(prom_config(scrape, a.interval, str(a.out / "rules.yml")))
            return 0
        if a.cmd == "check-rules":
            missing = rules_drift(a.upstream_rules.read_text())
            for m in missing:
                print(f"not in the pinned clusterloader2 rules: {m}", file=sys.stderr)
            return 3 if missing else 0
        if a.cmd == "sample":
            return cmd_sample(a)
        if a.cmd == "dump-metrics":
            a.out.mkdir(parents=True, exist_ok=True)
            rc = 0
            for job in json.loads(a.scrape.read_text())["jobs"]:
                try:
                    (a.out / f"metrics-{job['job']}.txt").write_bytes(fetch_metrics(job))
                except (urllib.error.URLError, OSError, ssl.SSLError) as e:
                    print(f"{job['job']}: {e}", file=sys.stderr)
                    rc = 4
            return rc
        if a.cmd == "evaluate":
            if a.end <= a.start:
                raise UsageError("--end must be after --start")
            return cmd_evaluate(a)
        return cmd_compare(a)
    except UsageError as e:
        print(str(e), file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
